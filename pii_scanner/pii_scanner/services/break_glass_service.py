"""Break-Glass Access service (Support request -> Admin decision -> DB view unlock).

Database-layer enforcement lives inside `_masking.is_break_glass_active` (PG) and
`saffron_masking.is_break_glass_active` (MySQL) plus role-restricted SECURITY
DEFINER routines. This service adds backend RBAC, field eligibility checks,
justification validation, live remaining-duration math, and full audit logging.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

from ..auth import AuthSession, require_roles
from ..masking.policy import PolicyResolver
from ..security_store import (
    AuditEventRecord,
    BreakGlassGrantRecord,
    BreakGlassRequestRecord,
    SecurityStore,
    new_id,
    utc_now,
)

logger = logging.getLogger(__name__)

MIN_JUSTIFICATION_LEN = 10
MAX_JUSTIFICATION_LEN = 1000
MAX_DURATION_MINUTES = 240


class BreakGlassError(Exception):
    """Raised on invalid break-glass workflow inputs or state transitions."""


class BreakGlassService:
    """Backend service managing single-field temporary Break-Glass access."""

    def __init__(
        self,
        settings: dict[str, Any],
        policy: dict[str, Any],
        store: SecurityStore,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._store = store

    # ── Field eligibility (Support) ───────────────────────────────────────────

    def list_eligible_fields(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        catalog_path: Path | None = None,
    ) -> dict[str, list[dict[str, str]]]:
        """Return `{table: [{column, tag, effective_action}]}` eligible for Break-Glass.

        Only columns that are currently masked for Support (`action != 'REVEAL'`)
        are eligible. Never exposes unrestricted raw-table selection.
        """
        require_roles(session, {"Support"}, store=self._store, resource="bg_eligible_fields")
        db = db_backend.lower()
        entries = self._load_catalog_entries(db, catalog_path)
        resolver = PolicyResolver(self._policy)

        eligible: dict[str, list[dict[str, str]]] = {}
        for e in entries:
            act = resolver.resolve(
                "Support",
                e["tag"],
                e.get("pii_types") or [],
                e.get("content_kind", "value"),
            )
            if act.action == "REVEAL":
                continue
            eligible.setdefault(e["table"], []).append({
                "column": e["column"],
                "tag": e["tag"],
                "effective_action": act.action,
            })

        return {
            tbl: sorted(cols, key=lambda c: c["column"])
            for tbl, cols in sorted(eligible.items())
        }

    # ── Support request submission ────────────────────────────────────────────

    def submit_request(
        self,
        session: AuthSession,
        db_backend: str,
        table_name: str,
        column_name: str,
        justification: str,
        *,
        catalog_path: Path | None = None,
    ) -> BreakGlassRequestRecord:
        require_roles(session, {"Support"}, store=self._store, resource="bg_submit_request")
        db = db_backend.lower()
        tbl = (table_name or "").strip()
        col = (column_name or "").strip()
        just = (justification or "").strip()

        if not tbl or not col or col == "*":
            raise BreakGlassError("Select exactly one approved table and one sensitive column.")
        if len(just) < MIN_JUSTIFICATION_LEN:
            raise BreakGlassError(
                f"Business justification is mandatory (minimum {MIN_JUSTIFICATION_LEN} characters)."
            )
        if len(just) > MAX_JUSTIFICATION_LEN:
            raise BreakGlassError(
                f"Business justification exceeds maximum length of {MAX_JUSTIFICATION_LEN} characters."
            )

        eligible = self.list_eligible_fields(session, db, catalog_path=catalog_path)
        if tbl not in eligible:
            raise BreakGlassError(f"Table {tbl!r} is not an approved table with masked fields.")
        eligible_cols = {c["column"]: c for c in eligible[tbl]}
        if col not in eligible_cols:
            raise BreakGlassError(
                f"Column '{tbl}.{col}' is not eligible for Break-Glass access."
            )

        req_id = new_id("BGR")
        rec = self._store.create_break_glass_request(
            request_id=req_id,
            requesting_user=session.username,
            database_id=db,
            table_name=tbl,
            column_name=col,
            justification=just,
        )
        self._audit(
            session,
            event_type="BREAK_GLASS_REQUESTED",
            severity="MEDIUM",
            database_id=db,
            resource=f"{tbl}.{col}",
            outcome="SUCCESS",
            details={
                "request_id": rec.request_id,
                "justification_length": len(just),
            },
        )
        return rec

    # ── Request & grant inspection ────────────────────────────────────────────

    def list_requests(
        self,
        session: AuthSession,
        *,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassRequestRecord]:
        require_roles(
            session, {"Admin", "Support", "Auditor"},
            store=self._store, resource="bg_list_requests",
        )
        user_filter = session.username if session.role == "Support" else None
        return self._store.list_break_glass_requests(
            requesting_user=user_filter, status=status, limit=limit
        )

    def list_grants(
        self,
        session: AuthSession,
        *,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassGrantRecord]:
        require_roles(
            session, {"Admin", "Support", "Auditor"},
            store=self._store, resource="bg_list_grants",
        )
        self._sync_and_audit_expirations(session)
        user_filter = session.username if session.role == "Support" else None
        return self._store.list_break_glass_grants(
            requesting_user=user_filter, status=status, limit=limit
        )

    @staticmethod
    def remaining_seconds(grant: BreakGlassGrantRecord) -> int:
        """Return remaining active seconds for a grant (0 if expired/revoked)."""
        if grant.grant_status != "ACTIVE" or grant.revoked_at is not None:
            return 0
        delta = int((grant.expires_at - utc_now()).total_seconds())
        return max(0, delta)

    @staticmethod
    def format_remaining(grant: BreakGlassGrantRecord) -> str:
        secs = BreakGlassService.remaining_seconds(grant)
        if secs <= 0:
            return "00:00:00"
        hrs, rem = divmod(secs, 3600)
        mins, sec = divmod(rem, 60)
        return f"{hrs:02d}:{mins:02d}:{sec:02d}"

    # ── Admin approval, rejection, revocation ─────────────────────────────────

    def approve_request(
        self,
        session: AuthSession,
        request_id: str,
        duration_minutes: int,
        *,
        note: str = "",
    ) -> tuple[BreakGlassRequestRecord, BreakGlassGrantRecord]:
        require_roles(session, {"Admin"}, store=self._store, resource=f"bg_approve:{request_id}")
        if duration_minutes < 1 or duration_minutes > MAX_DURATION_MINUTES:
            raise BreakGlassError(
                f"Duration must be between 1 and {MAX_DURATION_MINUTES} minutes."
            )
        req = self._store.get_break_glass_request(request_id)
        if req is None:
            raise BreakGlassError(f"Break-glass request not found: {request_id}")
        if req.requesting_user == session.username:
            self._audit(
                session,
                event_type="BREAK_GLASS_SELF_APPROVAL_BLOCKED",
                severity="HIGH",
                database_id=req.database_id,
                resource=f"{req.table_name}.{req.column_name}",
                outcome="DENIED",
                details={"request_id": request_id},
            )
            raise PermissionError("Users cannot approve their own break-glass request.")

        updated_req, grant = self._store.decide_break_glass_request(
            request_id=request_id,
            approver=session.username,
            approve=True,
            duration_minutes=duration_minutes,
            decision_note=note,
            grant_id=new_id("BGG"),
        )
        assert grant is not None
        self._audit(
            session,
            event_type="BREAK_GLASS_APPROVED",
            severity="HIGH",
            database_id=updated_req.database_id,
            resource=f"{updated_req.table_name}.{updated_req.column_name}",
            outcome="SUCCESS",
            details={
                "request_id": updated_req.request_id,
                "grant_id": grant.grant_id,
                "requesting_user": updated_req.requesting_user,
                "duration_minutes": duration_minutes,
                "expires_at": grant.expires_at.isoformat(),
            },
        )
        return updated_req, grant

    def reject_request(
        self,
        session: AuthSession,
        request_id: str,
        *,
        reason: str = "",
    ) -> BreakGlassRequestRecord:
        require_roles(session, {"Admin"}, store=self._store, resource=f"bg_reject:{request_id}")
        req = self._store.get_break_glass_request(request_id)
        if req is None:
            raise BreakGlassError(f"Break-glass request not found: {request_id}")
        if req.requesting_user == session.username:
            raise PermissionError("Users cannot decide their own break-glass request.")

        updated_req, _ = self._store.decide_break_glass_request(
            request_id=request_id,
            approver=session.username,
            approve=False,
            decision_note=reason,
        )
        self._audit(
            session,
            event_type="BREAK_GLASS_REJECTED",
            severity="MEDIUM",
            database_id=updated_req.database_id,
            resource=f"{updated_req.table_name}.{updated_req.column_name}",
            outcome="SUCCESS",
            details={
                "request_id": updated_req.request_id,
                "requesting_user": updated_req.requesting_user,
                "reason": reason,
            },
        )
        return updated_req

    def revoke_grant(
        self,
        session: AuthSession,
        grant_id: str,
    ) -> BreakGlassGrantRecord:
        require_roles(session, {"Admin"}, store=self._store, resource=f"bg_revoke:{grant_id}")
        grant = self._store.revoke_break_glass_grant(
            grant_id=grant_id, revoker=session.username
        )
        self._audit(
            session,
            event_type="BREAK_GLASS_REVOKED",
            severity="HIGH",
            database_id=grant.database_id,
            resource=f"{grant.table_name}.{grant.column_name}",
            outcome="SUCCESS",
            details={
                "grant_id": grant.grant_id,
                "requesting_user": grant.requesting_user,
            },
        )
        return grant

    # ── internal helpers ──────────────────────────────────────────────────────

    def _sync_and_audit_expirations(self, session: AuthSession) -> None:
        try:
            expired = self._store.sync_expired_grants()
            for g in expired:
                self._audit(
                    session,
                    event_type="BREAK_GLASS_EXPIRED",
                    severity="INFO",
                    database_id=g.database_id,
                    resource=f"{g.table_name}.{g.column_name}",
                    outcome="SUCCESS",
                    details={"grant_id": g.grant_id, "requesting_user": g.requesting_user},
                )
        except Exception as exc:
            logger.debug("Sync expired grants skipped: %s", exc)

    def _load_catalog_entries(
        self, db_backend: str, catalog_path: Path | None
    ) -> list[dict[str, Any]]:
        if catalog_path and catalog_path.exists():
            return yaml.safe_load(catalog_path.read_text(encoding="utf-8")) or []
        default_path = Path(f"catalog_{db_backend}.yaml")
        if default_path.exists():
            return yaml.safe_load(default_path.read_text(encoding="utf-8")) or []
        cols = self._store.get_latest_scan_columns(db_backend)
        if cols:
            return cols
        raise BreakGlassError(
            f"No scan catalog found for {db_backend}. An Admin must run a PII scan first."
        )

    def _audit(
        self,
        session: AuthSession,
        *,
        event_type: str,
        severity: str,
        database_id: str,
        resource: str,
        outcome: str,
        details: dict[str, Any],
    ) -> None:
        try:
            self._store.append_audit_event(
                AuditEventRecord(
                    event_id=new_id("AUD"),
                    ts=utc_now(),
                    actor=session.username,
                    actor_role=session.role,
                    event_type=event_type,
                    severity=severity,
                    database_id=database_id,
                    resource=resource,
                    outcome=outcome,
                    details=details,
                )
            )
        except Exception as exc:
            logger.debug("Break-glass audit skipped: %s", exc)
