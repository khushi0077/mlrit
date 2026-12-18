"""Security Operations & Oversight Store (`_saffron_sec` / `saffron_security`).

Stores strictly sanitised security metadata:
  - audit_logs             (append-only operational & security audit trail)
  - scan_history           (PII scan summaries and column tags, zero raw values)
  - masking_history        (apply / remove / audit runs & checksum verification)
  - exposure_snapshots     (aggregate card exposure metrics & protection status)
  - exposure_card_summary  (per-card HMAC-SHA256 digests & counts, zero PANs)
  - security_alerts        (deterministic & isolated-AI alerts + lifecycle state)

Break-glass requests and grants are stored in the masking schema
(`_masking` / `saffron_masking`) so database views check them directly, while
`MemorySecurityStore` mirrors all tables in-memory for offline unit tests.

Trust boundary:
  - Raw tables in `public` / `saffron_bank` are never modified.
  - Restricted roles (`Support`, `Analyst`, `Auditor`) receive zero direct write
    grants on oversight tables and zero access to raw data or HMAC keys.
  - Authenticated sessions execute DB operations using their own connection and
    role-scoped SECURITY DEFINER procedures wherever possible.
"""

from __future__ import annotations

import abc
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> datetime:
    """Return current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    """Return ISO-8601 UTC string."""
    val = dt or utc_now()
    if val.tzinfo is None:
        val = val.replace(tzinfo=timezone.utc)
    return val.astimezone(timezone.utc).isoformat()


def parse_dt(val: Any) -> datetime:
    """Normalize DB datetime or ISO string to timezone-aware UTC datetime."""
    if isinstance(val, datetime):
        return val if val.tzinfo else val.replace(tzinfo=timezone.utc)
    s = str(val).strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def new_id(prefix: str) -> str:
    """Generate a compact deterministic-format unique identifier."""
    stamp = utc_now().strftime("%Y%m%d%H%M%S")
    return f"{prefix}-{stamp}-{uuid.uuid4().hex[:8].upper()}"


# ── Domain records (strictly sanitised; zero raw PII or secrets) ──────────────

@dataclass
class AuditEventRecord:
    event_id: str
    ts: datetime
    actor: str
    actor_role: str
    event_type: str
    severity: str       # INFO | LOW | MEDIUM | HIGH | CRITICAL
    database_id: str
    resource: str
    outcome: str        # SUCCESS | DENIED | ERROR
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanHistoryRecord:
    scan_id: str
    ts: datetime
    database_id: str
    triggered_by: str
    table_count: int
    column_count: int
    tag_counts: dict[str, int]
    columns: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class MaskingHistoryRecord:
    run_id: str
    ts: datetime
    database_id: str
    operation: str      # APPLY | REMOVE | AUDIT
    actor: str
    checksum_verified: bool
    residual_count: int
    status: str         # SUCCESS | FAILED | DRY_RUN
    summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExposureCardRecord:
    card_hmac: str
    locations: dict[str, int]
    total_occurrences: int
    protection_status: str   # MASKED | UNMASKED | UNKNOWN


@dataclass
class ExposureSnapshotRecord:
    snapshot_id: str
    ts: datetime
    database_id: str
    triggered_by: str
    unique_cards_count: int
    total_occurrences: int
    multi_location_cards_count: int
    location_counts: dict[str, int]
    protection_status: dict[str, Any]
    cards: list[ExposureCardRecord] = field(default_factory=list)


@dataclass
class SecurityAlertRecord:
    alert_id: str
    fingerprint: str
    created_at: datetime
    updated_at: datetime
    severity: str       # CRITICAL | HIGH | MEDIUM | LOW
    title: str
    database_id: str
    resource: str
    evidence: dict[str, Any]
    explanation: str
    recommendation: str
    status: str         # OPEN | ACKNOWLEDGED | RESOLVED
    source: str         # DETERMINISTIC | AI_CORRELATED
    acknowledged_by: str | None = None
    acknowledged_at: datetime | None = None
    resolved_by: str | None = None
    resolved_at: datetime | None = None
    resolution_note: str | None = None


@dataclass
class BreakGlassRequestRecord:
    request_id: str
    requesting_user: str
    database_id: str
    table_name: str
    column_name: str
    justification: str
    status: str         # PENDING | APPROVED | REJECTED
    requested_at: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_note: str | None = None


@dataclass
class BreakGlassGrantRecord:
    grant_id: str
    request_id: str
    requesting_user: str
    approving_admin: str
    database_id: str
    table_name: str
    column_name: str
    justification: str
    created_at: datetime
    expires_at: datetime
    grant_status: str   # ACTIVE | EXPIRED | REVOKED
    revoked_by: str | None = None
    revoked_at: datetime | None = None


# ── Abstract store interface ──────────────────────────────────────────────────

class SecurityStore(abc.ABC):
    """Persistence contract for audit, history, exposure, alerts, and break-glass."""

    @abc.abstractmethod
    def append_audit_event(self, event: AuditEventRecord) -> None: ...

    @abc.abstractmethod
    def list_audit_events(
        self,
        *,
        actor: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]: ...

    @abc.abstractmethod
    def record_scan(self, rec: ScanHistoryRecord) -> None: ...

    @abc.abstractmethod
    def list_scan_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[ScanHistoryRecord]: ...

    def get_latest_scan_columns(self, database_id: str) -> list[dict[str, Any]]:
        """Return column metadata from the latest scan without requiring full scan history rights."""
        hist = self.list_scan_history(database_id=database_id, limit=1)
        return hist[0].columns if hist else []

    @abc.abstractmethod
    def record_masking_run(self, rec: MaskingHistoryRecord) -> None: ...

    @abc.abstractmethod
    def list_masking_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[MaskingHistoryRecord]: ...

    @abc.abstractmethod
    def save_exposure_snapshot(self, snap: ExposureSnapshotRecord) -> None: ...

    @abc.abstractmethod
    def get_latest_exposure_snapshot(
        self, database_id: str | None = None
    ) -> ExposureSnapshotRecord | None: ...

    @abc.abstractmethod
    def list_exposure_snapshots(
        self, database_id: str | None = None, limit: int = 10
    ) -> list[ExposureSnapshotRecord]: ...

    @abc.abstractmethod
    def upsert_alert(self, alert: SecurityAlertRecord) -> SecurityAlertRecord: ...

    @abc.abstractmethod
    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[SecurityAlertRecord]: ...

    @abc.abstractmethod
    def get_alert(self, alert_id: str) -> SecurityAlertRecord | None: ...

    @abc.abstractmethod
    def update_alert_status(
        self,
        alert_id: str,
        *,
        status: str,
        actor: str,
        note: str | None = None,
    ) -> SecurityAlertRecord: ...

    # Break-glass persistence hooks (live DB stores delegate to DB routines/tables)

    @abc.abstractmethod
    def create_break_glass_request(
        self,
        *,
        request_id: str,
        requesting_user: str,
        database_id: str,
        table_name: str,
        column_name: str,
        justification: str,
    ) -> BreakGlassRequestRecord: ...

    @abc.abstractmethod
    def list_break_glass_requests(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassRequestRecord]: ...

    @abc.abstractmethod
    def get_break_glass_request(
        self, request_id: str
    ) -> BreakGlassRequestRecord | None: ...

    @abc.abstractmethod
    def decide_break_glass_request(
        self,
        *,
        request_id: str,
        approver: str,
        approve: bool,
        duration_minutes: int | None = None,
        decision_note: str | None = None,
        grant_id: str | None = None,
    ) -> tuple[BreakGlassRequestRecord, BreakGlassGrantRecord | None]: ...

    @abc.abstractmethod
    def revoke_break_glass_grant(
        self, *, grant_id: str, revoker: str
    ) -> BreakGlassGrantRecord: ...

    @abc.abstractmethod
    def list_break_glass_grants(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassGrantRecord]: ...

    @abc.abstractmethod
    def sync_expired_grants(self) -> list[BreakGlassGrantRecord]: ...

    @abc.abstractmethod
    def is_break_glass_active(
        self, *, username: str, table_name: str, column_name: str
    ) -> bool: ...


# ── In-Memory implementation (unit tests / offline simulation) ────────────────

class MemorySecurityStore(SecurityStore):
    """In-memory SecurityStore preserving DB semantics for offline unit tests."""

    def __init__(self) -> None:
        self.audit_events: list[AuditEventRecord] = []
        self.scans: list[ScanHistoryRecord] = []
        self.masking_runs: list[MaskingHistoryRecord] = []
        self.exposures: list[ExposureSnapshotRecord] = []
        self.alerts: dict[str, SecurityAlertRecord] = {}
        self.bg_requests: dict[str, BreakGlassRequestRecord] = {}
        self.bg_grants: dict[str, BreakGlassGrantRecord] = {}

    def append_audit_event(self, event: AuditEventRecord) -> None:
        self.audit_events.append(event)

    def list_audit_events(
        self,
        *,
        actor: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]:
        items = self.audit_events
        if actor is not None:
            items = [e for e in items if e.actor == actor]
        if event_type is not None:
            items = [e for e in items if e.event_type == event_type]
        return sorted(items, key=lambda e: e.ts, reverse=True)[:limit]

    def record_scan(self, rec: ScanHistoryRecord) -> None:
        self.scans.append(rec)

    def list_scan_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[ScanHistoryRecord]:
        items = [s for s in self.scans if database_id is None or s.database_id == database_id]
        return sorted(items, key=lambda s: s.ts, reverse=True)[:limit]

    def record_masking_run(self, rec: MaskingHistoryRecord) -> None:
        self.masking_runs.append(rec)

    def list_masking_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[MaskingHistoryRecord]:
        items = [
            m for m in self.masking_runs
            if database_id is None or m.database_id == database_id
        ]
        return sorted(items, key=lambda m: m.ts, reverse=True)[:limit]

    def save_exposure_snapshot(self, snap: ExposureSnapshotRecord) -> None:
        self.exposures.append(snap)

    def get_latest_exposure_snapshot(
        self, database_id: str | None = None
    ) -> ExposureSnapshotRecord | None:
        snaps = self.list_exposure_snapshots(database_id=database_id, limit=1)
        return snaps[0] if snaps else None

    def list_exposure_snapshots(
        self, database_id: str | None = None, limit: int = 10
    ) -> list[ExposureSnapshotRecord]:
        items = [
            s for s in self.exposures
            if database_id is None or s.database_id == database_id
        ]
        return sorted(items, key=lambda s: s.ts, reverse=True)[:limit]

    def upsert_alert(self, alert: SecurityAlertRecord) -> SecurityAlertRecord:
        # Deduplicate open/acknowledged alerts sharing the same fingerprint.
        for existing in self.alerts.values():
            if existing.fingerprint == alert.fingerprint and existing.status != "RESOLVED":
                existing.updated_at = alert.updated_at
                existing.evidence = alert.evidence
                existing.explanation = alert.explanation
                existing.recommendation = alert.recommendation
                if _sev_rank(alert.severity) < _sev_rank(existing.severity):
                    existing.severity = alert.severity
                return existing
        self.alerts[alert.alert_id] = alert
        return alert

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[SecurityAlertRecord]:
        items = list(self.alerts.values())
        if severity is not None:
            items = [a for a in items if a.severity == severity]
        if status is not None:
            items = [a for a in items if a.status == status]
        return sorted(
            items,
            key=lambda a: (_sev_rank(a.severity), -a.updated_at.timestamp()),
        )[:limit]

    def get_alert(self, alert_id: str) -> SecurityAlertRecord | None:
        return self.alerts.get(alert_id)

    def update_alert_status(
        self,
        alert_id: str,
        *,
        status: str,
        actor: str,
        note: str | None = None,
    ) -> SecurityAlertRecord:
        alert = self.alerts.get(alert_id)
        if alert is None:
            raise KeyError(f"Alert not found: {alert_id}")
        now = utc_now()
        alert.status = status
        alert.updated_at = now
        if status == "ACKNOWLEDGED":
            alert.acknowledged_by = actor
            alert.acknowledged_at = now
        elif status == "RESOLVED":
            alert.resolved_by = actor
            alert.resolved_at = now
            alert.resolution_note = note
        return alert

    def create_break_glass_request(
        self,
        *,
        request_id: str,
        requesting_user: str,
        database_id: str,
        table_name: str,
        column_name: str,
        justification: str,
    ) -> BreakGlassRequestRecord:
        rec = BreakGlassRequestRecord(
            request_id=request_id,
            requesting_user=requesting_user,
            database_id=database_id,
            table_name=table_name,
            column_name=column_name,
            justification=justification,
            status="PENDING",
            requested_at=utc_now(),
        )
        self.bg_requests[request_id] = rec
        return rec

    def list_break_glass_requests(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassRequestRecord]:
        items = list(self.bg_requests.values())
        if requesting_user is not None:
            items = [r for r in items if r.requesting_user == requesting_user]
        if status is not None:
            items = [r for r in items if r.status == status]
        return sorted(items, key=lambda r: r.requested_at, reverse=True)[:limit]

    def get_break_glass_request(
        self, request_id: str
    ) -> BreakGlassRequestRecord | None:
        return self.bg_requests.get(request_id)

    def decide_break_glass_request(
        self,
        *,
        request_id: str,
        approver: str,
        approve: bool,
        duration_minutes: int | None = None,
        decision_note: str | None = None,
        grant_id: str | None = None,
    ) -> tuple[BreakGlassRequestRecord, BreakGlassGrantRecord | None]:
        req = self.bg_requests.get(request_id)
        if req is None:
            raise KeyError(f"Break-glass request not found: {request_id}")
        if req.status != "PENDING":
            raise ValueError(f"Request {request_id} is already {req.status}.")
        if approver == req.requesting_user:
            raise PermissionError("Requesters cannot approve or reject their own request.")

        now = utc_now()
        req.decided_by = approver
        req.decided_at = now
        req.decision_note = decision_note
        if not approve:
            req.status = "REJECTED"
            return req, None

        if not duration_minutes or duration_minutes <= 0:
            raise ValueError("duration_minutes must be > 0 for approval.")
        from datetime import timedelta
        req.status = "APPROVED"
        gid = grant_id or new_id("BGG")
        grant = BreakGlassGrantRecord(
            grant_id=gid,
            request_id=req.request_id,
            requesting_user=req.requesting_user,
            approving_admin=approver,
            database_id=req.database_id,
            table_name=req.table_name,
            column_name=req.column_name,
            justification=req.justification,
            created_at=now,
            expires_at=now + timedelta(minutes=duration_minutes),
            grant_status="ACTIVE",
        )
        self.bg_grants[gid] = grant
        return req, grant

    def revoke_break_glass_grant(
        self, *, grant_id: str, revoker: str
    ) -> BreakGlassGrantRecord:
        grant = self.bg_grants.get(grant_id)
        if grant is None:
            raise KeyError(f"Grant not found: {grant_id}")
        if grant.grant_status != "ACTIVE":
            raise ValueError(f"Grant {grant_id} is not ACTIVE ({grant.grant_status}).")
        grant.grant_status = "REVOKED"
        grant.revoked_by = revoker
        grant.revoked_at = utc_now()
        return grant

    def list_break_glass_grants(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassGrantRecord]:
        self.sync_expired_grants()
        items = list(self.bg_grants.values())
        if requesting_user is not None:
            items = [g for g in items if g.requesting_user == requesting_user]
        if status is not None:
            items = [g for g in items if g.grant_status == status]
        return sorted(items, key=lambda g: g.created_at, reverse=True)[:limit]

    def sync_expired_grants(self) -> list[BreakGlassGrantRecord]:
        now = utc_now()
        expired: list[BreakGlassGrantRecord] = []
        for g in self.bg_grants.values():
            if g.grant_status == "ACTIVE" and g.expires_at <= now:
                g.grant_status = "EXPIRED"
                expired.append(g)
        return expired

    def is_break_glass_active(
        self, *, username: str, table_name: str, column_name: str
    ) -> bool:
        now = utc_now()
        return any(
            g.requesting_user == username
            and g.table_name == table_name
            and g.column_name == column_name
            and g.grant_status == "ACTIVE"
            and g.revoked_at is None
            and g.expires_at > now
            for g in self.bg_grants.values()
        )


def _sev_rank(severity: str) -> int:
    return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(severity, 4)


# ── Database-backed implementations (PostgreSQL & MySQL) ──────────────────────

class _BaseSqlSecurityStore(SecurityStore, abc.ABC):
    """Shared parameterized SQL behavior across PostgreSQL and MySQL."""

    def __init__(self, conn_factory) -> None:
        """*conn_factory* returns a live DB connection for the current session."""
        self._conn_factory = conn_factory

    def _with_conn(self, fn):
        conn = self._conn_factory()
        try:
            return fn(conn)
        finally:
            conn.close()


class PostgresSecurityStore(_BaseSqlSecurityStore):
    """PostgreSQL security store backed by `_saffron_sec` and `_masking`."""

    @staticmethod
    def bootstrap_statements(
        roles: list[dict[str, Any]],
        users: list[dict[str, str]] | None = None,
    ) -> list[str]:
        """Return idempotent DDL creating `_saffron_sec` and least-privilege grants."""
        users = users or []
        stmts = [
            "CREATE SCHEMA IF NOT EXISTS _saffron_sec",
            "REVOKE ALL ON SCHEMA _saffron_sec FROM PUBLIC",
            """
            CREATE TABLE IF NOT EXISTS _saffron_sec.audit_logs (
                event_id    TEXT PRIMARY KEY,
                ts          TIMESTAMPTZ NOT NULL,
                actor       TEXT NOT NULL,
                actor_role  TEXT NOT NULL,
                event_type  TEXT NOT NULL,
                severity    TEXT NOT NULL,
                database_id TEXT NOT NULL,
                resource    TEXT NOT NULL,
                outcome     TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}'
            )
            """,
            "CREATE INDEX IF NOT EXISTS ix_sec_audit_ts ON _saffron_sec.audit_logs (ts DESC)",
            "CREATE INDEX IF NOT EXISTS ix_sec_audit_actor ON _saffron_sec.audit_logs (actor, ts DESC)",
            """
            CREATE TABLE IF NOT EXISTS _saffron_sec.scan_history (
                scan_id        TEXT PRIMARY KEY,
                ts             TIMESTAMPTZ NOT NULL,
                database_id    TEXT NOT NULL,
                triggered_by   TEXT NOT NULL,
                table_count    INTEGER NOT NULL,
                column_count   INTEGER NOT NULL,
                tag_counts_json TEXT NOT NULL,
                columns_json   TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS _saffron_sec.masking_history (
                run_id            TEXT PRIMARY KEY,
                ts                TIMESTAMPTZ NOT NULL,
                database_id       TEXT NOT NULL,
                operation         TEXT NOT NULL,
                actor             TEXT NOT NULL,
                checksum_verified BOOLEAN NOT NULL,
                residual_count    INTEGER NOT NULL,
                status            TEXT NOT NULL,
                summary_json      TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS _saffron_sec.exposure_snapshots (
                snapshot_id                TEXT PRIMARY KEY,
                ts                         TIMESTAMPTZ NOT NULL,
                database_id                TEXT NOT NULL,
                triggered_by               TEXT NOT NULL,
                unique_cards_count         INTEGER NOT NULL,
                total_occurrences          INTEGER NOT NULL,
                multi_location_cards_count INTEGER NOT NULL,
                location_counts_json       TEXT NOT NULL,
                protection_status_json     TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS _saffron_sec.exposure_card_summary (
                snapshot_id       TEXT NOT NULL REFERENCES _saffron_sec.exposure_snapshots(snapshot_id) ON DELETE CASCADE,
                card_hmac         CHAR(64) NOT NULL,
                locations_json    TEXT NOT NULL,
                total_occurrences INTEGER NOT NULL,
                protection_status TEXT NOT NULL,
                PRIMARY KEY (snapshot_id, card_hmac)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS _saffron_sec.security_alerts (
                alert_id        TEXT PRIMARY KEY,
                fingerprint     TEXT NOT NULL,
                created_at      TIMESTAMPTZ NOT NULL,
                updated_at      TIMESTAMPTZ NOT NULL,
                severity        TEXT NOT NULL,
                title           TEXT NOT NULL,
                database_id     TEXT NOT NULL,
                resource        TEXT NOT NULL,
                evidence_json   TEXT NOT NULL,
                explanation     TEXT NOT NULL,
                recommendation  TEXT NOT NULL,
                status          TEXT NOT NULL,
                source          TEXT NOT NULL,
                acknowledged_by TEXT,
                acknowledged_at TIMESTAMPTZ,
                resolved_by     TEXT,
                resolved_at     TIMESTAMPTZ,
                resolution_note TEXT
            )
            """,
            "REVOKE ALL ON ALL TABLES IN SCHEMA _saffron_sec FROM PUBLIC",
            # Own-actions audit view for restricted roles (derived from session_user)
            """
            CREATE OR REPLACE VIEW _saffron_sec.audit_logs_own
            WITH (security_barrier=true) AS
            SELECT event_id, ts, actor, actor_role, event_type, severity,
                   database_id, resource, outcome, details_json
            FROM _saffron_sec.audit_logs
            WHERE actor = session_user
            """,
            "REVOKE ALL ON _saffron_sec.audit_logs_own FROM PUBLIC",
            # Append-only audit procedure: actor is derived from session_user inside DB
            # (only DB owner logging LOGIN_FAILED may supply attempted username as p_actor)
            "DROP FUNCTION IF EXISTS public.sec_append_audit(TEXT,TIMESTAMPTZ,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT)",
            """
            CREATE OR REPLACE FUNCTION public.sec_append_audit(
                p_event_id TEXT, p_ts TIMESTAMPTZ, p_actor_role TEXT,
                p_event_type TEXT, p_severity TEXT, p_database_id TEXT,
                p_resource TEXT, p_outcome TEXT, p_details_json TEXT,
                p_actor TEXT DEFAULT NULL
            ) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _saffron_sec, pg_catalog AS $$
            DECLARE
                v_actor TEXT := session_user;
            BEGIN
                IF session_user = current_user
                   AND p_event_type = 'LOGIN_FAILED'
                   AND NULLIF(btrim(COALESCE(p_actor, '')), '') IS NOT NULL THEN
                    v_actor := left(btrim(p_actor), 64);
                END IF;
                INSERT INTO _saffron_sec.audit_logs
                    (event_id, ts, actor, actor_role, event_type, severity,
                     database_id, resource, outcome, details_json)
                VALUES
                    (p_event_id, p_ts, v_actor, p_actor_role, p_event_type,
                     p_severity, p_database_id, p_resource, p_outcome, p_details_json);
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.sec_append_audit(TEXT,TIMESTAMPTZ,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC",
            # Safe latest-scan column schema reader (zero raw PII; lets Support/Analyst inspect policy columns)
            """
            CREATE OR REPLACE FUNCTION public.sec_latest_scan_columns(p_db TEXT)
            RETURNS TEXT LANGUAGE sql STABLE SECURITY DEFINER
            SET search_path = _saffron_sec, pg_catalog AS $$
                SELECT COALESCE(
                    (SELECT columns_json FROM _saffron_sec.scan_history
                     WHERE database_id = p_db ORDER BY ts DESC LIMIT 1),
                    '[]'
                );
            $$
            """,
            "REVOKE ALL ON FUNCTION public.sec_latest_scan_columns(TEXT) FROM PUBLIC",
        ]
        # Grant strictly scoped oversight access to both db_role and NOINHERIT users.
        for rc in roles:
            rname = rc["name"]
            db_role = rc["db_role"]
            principals = [db_role] + [
                u["username"] for u in users if u.get("role") == rname
            ]
            for p in principals:
                stmts.append(f'GRANT USAGE ON SCHEMA _saffron_sec TO "{p}"')
                stmts.append(
                    'GRANT EXECUTE ON FUNCTION public.sec_append_audit(TEXT,TIMESTAMPTZ,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) '
                    f'TO "{p}"'
                )
                stmts.append(
                    f'GRANT EXECUTE ON FUNCTION public.sec_latest_scan_columns(TEXT) TO "{p}"'
                )
                if rname == "Admin":
                    stmts.append(f'GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA _saffron_sec TO "{p}"')
                elif rname == "Auditor":
                    stmts.append(f'GRANT SELECT ON ALL TABLES IN SCHEMA _saffron_sec TO "{p}"')
                elif rname == "Analyst":
                    stmts.append(f'GRANT SELECT ON _saffron_sec.audit_logs_own TO "{p}"')
                    stmts.append(f'GRANT SELECT ON _saffron_sec.exposure_snapshots TO "{p}"')
                    stmts.append(f'GRANT SELECT ON _saffron_sec.exposure_card_summary TO "{p}"')
                elif rname == "Support":
                    stmts.append(f'GRANT SELECT ON _saffron_sec.audit_logs_own TO "{p}"')
        return stmts

    def append_audit_event(self, event: AuditEventRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.sec_append_audit(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        event.event_id, event.ts, event.actor_role,
                        event.event_type, event.severity, event.database_id,
                        event.resource, event.outcome, json.dumps(event.details),
                        event.actor,
                    ),
                )
            conn.commit()
        self._with_conn(_run)

    def list_audit_events(
        self,
        *,
        actor: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]:
        def _run(conn):
            tbl = "_saffron_sec.audit_logs_own" if actor is not None else "_saffron_sec.audit_logs"
            clauses: list[str] = []
            params: list[Any] = []
            if actor is not None:
                clauses.append("actor = %s")
                params.append(actor)
            if event_type is not None:
                clauses.append("event_type = %s")
                params.append(event_type)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT event_id, ts, actor, actor_role, event_type, severity, "
                    f"database_id, resource, outcome, details_json "
                    f"FROM {tbl} {where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                AuditEventRecord(
                    event_id=r[0], ts=parse_dt(r[1]), actor=r[2], actor_role=r[3],
                    event_type=r[4], severity=r[5], database_id=r[6], resource=r[7],
                    outcome=r[8], details=json.loads(r[9] or "{}"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def record_scan(self, rec: ScanHistoryRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO _saffron_sec.scan_history "
                    "(scan_id, ts, database_id, triggered_by, table_count, column_count, tag_counts_json, columns_json) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        rec.scan_id, rec.ts, rec.database_id, rec.triggered_by,
                        rec.table_count, rec.column_count,
                        json.dumps(rec.tag_counts), json.dumps(rec.columns),
                    ),
                )
            conn.commit()
        self._with_conn(_run)

    def get_latest_scan_columns(self, database_id: str) -> list[dict[str, Any]]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute("SELECT public.sec_latest_scan_columns(%s)", (database_id,))
                row = cur.fetchone()
            return json.loads(row[0] or "[]") if row else []
        return self._with_conn(_run)

    def list_scan_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[ScanHistoryRecord]:
        def _run(conn):
            where = "WHERE database_id = %s" if database_id else ""
            params: list[Any] = ([database_id] if database_id else []) + [limit]
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT scan_id, ts, database_id, triggered_by, table_count, column_count, "
                    f"tag_counts_json, columns_json FROM _saffron_sec.scan_history "
                    f"{where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                ScanHistoryRecord(
                    scan_id=r[0], ts=parse_dt(r[1]), database_id=r[2], triggered_by=r[3],
                    table_count=r[4], column_count=r[5],
                    tag_counts=json.loads(r[6] or "{}"),
                    columns=json.loads(r[7] or "[]"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def record_masking_run(self, rec: MaskingHistoryRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO _saffron_sec.masking_history "
                    "(run_id, ts, database_id, operation, actor, checksum_verified, residual_count, status, summary_json) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        rec.run_id, rec.ts, rec.database_id, rec.operation, rec.actor,
                        rec.checksum_verified, rec.residual_count, rec.status,
                        json.dumps(rec.summary),
                    ),
                )
            conn.commit()
        self._with_conn(_run)

    def list_masking_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[MaskingHistoryRecord]:
        def _run(conn):
            where = "WHERE database_id = %s" if database_id else ""
            params: list[Any] = ([database_id] if database_id else []) + [limit]
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT run_id, ts, database_id, operation, actor, checksum_verified, "
                    f"residual_count, status, summary_json FROM _saffron_sec.masking_history "
                    f"{where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                MaskingHistoryRecord(
                    run_id=r[0], ts=parse_dt(r[1]), database_id=r[2], operation=r[3],
                    actor=r[4], checksum_verified=bool(r[5]), residual_count=int(r[6]),
                    status=r[7], summary=json.loads(r[8] or "{}"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def save_exposure_snapshot(self, snap: ExposureSnapshotRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO _saffron_sec.exposure_snapshots "
                    "(snapshot_id, ts, database_id, triggered_by, unique_cards_count, "
                    "total_occurrences, multi_location_cards_count, location_counts_json, protection_status_json) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        snap.snapshot_id, snap.ts, snap.database_id, snap.triggered_by,
                        snap.unique_cards_count, snap.total_occurrences,
                        snap.multi_location_cards_count,
                        json.dumps(snap.location_counts),
                        json.dumps(snap.protection_status),
                    ),
                )
                if snap.cards:
                    cur.executemany(
                        "INSERT INTO _saffron_sec.exposure_card_summary "
                        "(snapshot_id, card_hmac, locations_json, total_occurrences, protection_status) "
                        "VALUES (%s, %s, %s, %s, %s)",
                        [
                            (
                                snap.snapshot_id, c.card_hmac,
                                json.dumps(c.locations), c.total_occurrences,
                                c.protection_status,
                            )
                            for c in snap.cards
                        ],
                    )
            conn.commit()
        self._with_conn(_run)

    def get_latest_exposure_snapshot(
        self, database_id: str | None = None
    ) -> ExposureSnapshotRecord | None:
        snaps = self.list_exposure_snapshots(database_id=database_id, limit=1)
        if not snaps:
            return None
        snap = snaps[0]
        def _load_cards(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT card_hmac, locations_json, total_occurrences, protection_status "
                    "FROM _saffron_sec.exposure_card_summary "
                    "WHERE snapshot_id = %s ORDER BY total_occurrences DESC",
                    (snap.snapshot_id,),
                )
                return [
                    ExposureCardRecord(
                        card_hmac=r[0], locations=json.loads(r[1] or "{}"),
                        total_occurrences=int(r[2]), protection_status=r[3],
                    )
                    for r in cur.fetchall()
                ]
        snap.cards = self._with_conn(_load_cards)
        return snap

    def list_exposure_snapshots(
        self, database_id: str | None = None, limit: int = 10
    ) -> list[ExposureSnapshotRecord]:
        def _run(conn):
            where = "WHERE database_id = %s" if database_id else ""
            params: list[Any] = ([database_id] if database_id else []) + [limit]
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT snapshot_id, ts, database_id, triggered_by, unique_cards_count, "
                    f"total_occurrences, multi_location_cards_count, location_counts_json, protection_status_json "
                    f"FROM _saffron_sec.exposure_snapshots {where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                ExposureSnapshotRecord(
                    snapshot_id=r[0], ts=parse_dt(r[1]), database_id=r[2], triggered_by=r[3],
                    unique_cards_count=int(r[4]), total_occurrences=int(r[5]),
                    multi_location_cards_count=int(r[6]),
                    location_counts=json.loads(r[7] or "{}"),
                    protection_status=json.loads(r[8] or "{}"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def upsert_alert(self, alert: SecurityAlertRecord) -> SecurityAlertRecord:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT alert_id, severity FROM _saffron_sec.security_alerts "
                    "WHERE fingerprint = %s AND status <> 'RESOLVED' LIMIT 1",
                    (alert.fingerprint,),
                )
                row = cur.fetchone()
                if row:
                    existing_id, existing_sev = row
                    new_sev = alert.severity if _sev_rank(alert.severity) < _sev_rank(existing_sev) else existing_sev
                    cur.execute(
                        "UPDATE _saffron_sec.security_alerts "
                        "SET updated_at=%s, severity=%s, evidence_json=%s, explanation=%s, recommendation=%s "
                        "WHERE alert_id=%s",
                        (
                            alert.updated_at, new_sev, json.dumps(alert.evidence),
                            alert.explanation, alert.recommendation, existing_id,
                        ),
                    )
                    conn.commit()
                    alert.alert_id = existing_id
                    alert.severity = new_sev
                    return alert
                cur.execute(
                    "INSERT INTO _saffron_sec.security_alerts "
                    "(alert_id, fingerprint, created_at, updated_at, severity, title, database_id, "
                    "resource, evidence_json, explanation, recommendation, status, source) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        alert.alert_id, alert.fingerprint, alert.created_at, alert.updated_at,
                        alert.severity, alert.title, alert.database_id, alert.resource,
                        json.dumps(alert.evidence), alert.explanation, alert.recommendation,
                        alert.status, alert.source,
                    ),
                )
            conn.commit()
            return alert
        return self._with_conn(_run)

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[SecurityAlertRecord]:
        def _run(conn):
            clauses, params = [], []
            if severity is not None:
                clauses.append("severity = %s")
                params.append(severity)
            if status is not None:
                clauses.append("status = %s")
                params.append(status)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT alert_id, fingerprint, created_at, updated_at, severity, title, "
                    f"database_id, resource, evidence_json, explanation, recommendation, status, "
                    f"source, acknowledged_by, acknowledged_at, resolved_by, resolved_at, resolution_note "
                    f"FROM _saffron_sec.security_alerts {where} "
                    f"ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, "
                    f"updated_at DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [_row_to_alert(r) for r in rows]
        return self._with_conn(_run)

    def get_alert(self, alert_id: str) -> SecurityAlertRecord | None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT alert_id, fingerprint, created_at, updated_at, severity, title, "
                    "database_id, resource, evidence_json, explanation, recommendation, status, "
                    "source, acknowledged_by, acknowledged_at, resolved_by, resolved_at, resolution_note "
                    "FROM _saffron_sec.security_alerts WHERE alert_id = %s",
                    (alert_id,),
                )
                row = cur.fetchone()
            return _row_to_alert(row) if row else None
        return self._with_conn(_run)

    def update_alert_status(
        self,
        alert_id: str,
        *,
        status: str,
        actor: str,
        note: str | None = None,
    ) -> SecurityAlertRecord:
        def _run(conn):
            now = utc_now()
            with conn.cursor() as cur:
                if status == "ACKNOWLEDGED":
                    cur.execute(
                        "UPDATE _saffron_sec.security_alerts "
                        "SET status=%s, updated_at=%s, acknowledged_by=%s, acknowledged_at=%s "
                        "WHERE alert_id=%s",
                        (status, now, actor, now, alert_id),
                    )
                elif status == "RESOLVED":
                    cur.execute(
                        "UPDATE _saffron_sec.security_alerts "
                        "SET status=%s, updated_at=%s, resolved_by=%s, resolved_at=%s, resolution_note=%s "
                        "WHERE alert_id=%s",
                        (status, now, actor, now, note, alert_id),
                    )
                else:
                    raise ValueError(f"Unsupported alert status: {status}")
                if cur.rowcount == 0:
                    raise KeyError(f"Alert not found: {alert_id}")
            conn.commit()
            updated = self.get_alert(alert_id)
            assert updated is not None
            return updated
        return self._with_conn(_run)

    def create_break_glass_request(
        self,
        *,
        request_id: str,
        requesting_user: str,
        database_id: str,
        table_name: str,
        column_name: str,
        justification: str,
    ) -> BreakGlassRequestRecord:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.bg_submit_request(%s, %s, %s, %s, %s)",
                    (request_id, database_id, table_name, column_name, justification),
                )
            conn.commit()
            rec = self.get_break_glass_request(request_id)
            assert rec is not None
            return rec
        return self._with_conn(_run)

    def list_break_glass_requests(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassRequestRecord]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT request_id, requesting_user, database_id, table_name, column_name, "
                    "justification, status, requested_at, decided_by, decided_at, decision_note "
                    "FROM public.bg_list_requests(%s, %s, %s)",
                    (requesting_user, status, limit),
                )
                return [_row_to_bg_req(r) for r in cur.fetchall()]
        return self._with_conn(_run)

    def get_break_glass_request(
        self, request_id: str
    ) -> BreakGlassRequestRecord | None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT request_id, requesting_user, database_id, table_name, column_name, "
                    "justification, status, requested_at, decided_by, decided_at, decision_note "
                    "FROM public.bg_list_requests(NULL, NULL, 500) WHERE request_id = %s",
                    (request_id,),
                )
                row = cur.fetchone()
            return _row_to_bg_req(row) if row else None
        return self._with_conn(_run)

    def decide_break_glass_request(
        self,
        *,
        request_id: str,
        approver: str,
        approve: bool,
        duration_minutes: int | None = None,
        decision_note: str | None = None,
        grant_id: str | None = None,
    ) -> tuple[BreakGlassRequestRecord, BreakGlassGrantRecord | None]:
        gid = grant_id or new_id("BGG")
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.bg_decide_request(%s, %s, %s, %s, %s)",
                    (request_id, approve, duration_minutes or 0, decision_note or "", gid),
                )
            conn.commit()
        self._with_conn(_run)
        req = self.get_break_glass_request(request_id)
        assert req is not None
        grant = None
        if approve:
            grants = [g for g in self.list_break_glass_grants(limit=200) if g.request_id == request_id]
            grant = grants[0] if grants else None
        return req, grant

    def revoke_break_glass_grant(
        self, *, grant_id: str, revoker: str
    ) -> BreakGlassGrantRecord:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute("SELECT public.bg_revoke_grant(%s)", (grant_id,))
            conn.commit()
        self._with_conn(_run)
        grants = [g for g in self.list_break_glass_grants(limit=500) if g.grant_id == grant_id]
        if not grants:
            raise KeyError(f"Grant not found: {grant_id}")
        return grants[0]

    def list_break_glass_grants(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassGrantRecord]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT grant_id, request_id, requesting_user, approving_admin, database_id, "
                    "table_name, column_name, justification, created_at, expires_at, grant_status, "
                    "revoked_by, revoked_at FROM public.bg_list_grants(%s, %s, %s)",
                    (requesting_user, status, limit),
                )
                return [_row_to_bg_grant(r) for r in cur.fetchall()]
        return self._with_conn(_run)

    def sync_expired_grants(self) -> list[BreakGlassGrantRecord]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT grant_id, request_id, requesting_user, approving_admin, database_id, "
                    "table_name, column_name, justification, created_at, expires_at, grant_status, "
                    "revoked_by, revoked_at FROM public.bg_sync_expired_grants()"
                )
                rows = cur.fetchall()
            conn.commit()
            return [_row_to_bg_grant(r) for r in rows]
        return self._with_conn(_run)

    def is_break_glass_active(
        self, *, username: str, table_name: str, column_name: str
    ) -> bool:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT public.bg_is_active_for(%s, %s, %s)",
                    (username, table_name, column_name),
                )
                row = cur.fetchone()
                return bool(row[0]) if row else False
        return self._with_conn(_run)


class MySQLSecurityStore(_BaseSqlSecurityStore):
    """MySQL security store backed by `saffron_security` and `saffron_masking`."""

    @staticmethod
    def bootstrap_statements(roles: list[dict[str, Any]], users: list[dict[str, str]]) -> list[str]:
        """Return idempotent DDL creating `saffron_security` and scoped grants."""
        stmts = [
            "CREATE DATABASE IF NOT EXISTS saffron_security CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci",
            """
            CREATE TABLE IF NOT EXISTS saffron_security.audit_logs (
                event_id    VARCHAR(48) PRIMARY KEY,
                ts          DATETIME(6) NOT NULL,
                actor       VARCHAR(64) NOT NULL,
                actor_role  VARCHAR(32) NOT NULL,
                event_type  VARCHAR(64) NOT NULL,
                severity    VARCHAR(16) NOT NULL,
                database_id VARCHAR(32) NOT NULL,
                resource    VARCHAR(128) NOT NULL,
                outcome     VARCHAR(16) NOT NULL,
                details_json LONGTEXT NOT NULL,
                INDEX ix_sec_audit_ts (ts),
                INDEX ix_sec_audit_actor (actor, ts)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE TABLE IF NOT EXISTS saffron_security.scan_history (
                scan_id         VARCHAR(48) PRIMARY KEY,
                ts              DATETIME(6) NOT NULL,
                database_id     VARCHAR(32) NOT NULL,
                triggered_by    VARCHAR(64) NOT NULL,
                table_count     INT NOT NULL,
                column_count    INT NOT NULL,
                tag_counts_json TEXT NOT NULL,
                columns_json    LONGTEXT NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE TABLE IF NOT EXISTS saffron_security.masking_history (
                run_id            VARCHAR(48) PRIMARY KEY,
                ts                DATETIME(6) NOT NULL,
                database_id       VARCHAR(32) NOT NULL,
                operation         VARCHAR(16) NOT NULL,
                actor             VARCHAR(64) NOT NULL,
                checksum_verified TINYINT(1) NOT NULL,
                residual_count    INT NOT NULL,
                status            VARCHAR(16) NOT NULL,
                summary_json      LONGTEXT NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE TABLE IF NOT EXISTS saffron_security.exposure_snapshots (
                snapshot_id                VARCHAR(48) PRIMARY KEY,
                ts                         DATETIME(6) NOT NULL,
                database_id                VARCHAR(32) NOT NULL,
                triggered_by               VARCHAR(64) NOT NULL,
                unique_cards_count         INT NOT NULL,
                total_occurrences          INT NOT NULL,
                multi_location_cards_count INT NOT NULL,
                location_counts_json       TEXT NOT NULL,
                protection_status_json     TEXT NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE TABLE IF NOT EXISTS saffron_security.exposure_card_summary (
                snapshot_id       VARCHAR(48) NOT NULL,
                card_hmac         CHAR(64) NOT NULL,
                locations_json    TEXT NOT NULL,
                total_occurrences INT NOT NULL,
                protection_status VARCHAR(24) NOT NULL,
                PRIMARY KEY (snapshot_id, card_hmac),
                CONSTRAINT fk_exp_snap FOREIGN KEY (snapshot_id)
                    REFERENCES saffron_security.exposure_snapshots(snapshot_id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE TABLE IF NOT EXISTS saffron_security.security_alerts (
                alert_id        VARCHAR(48) PRIMARY KEY,
                fingerprint     VARCHAR(128) NOT NULL,
                created_at      DATETIME(6) NOT NULL,
                updated_at      DATETIME(6) NOT NULL,
                severity        VARCHAR(16) NOT NULL,
                title           VARCHAR(255) NOT NULL,
                database_id     VARCHAR(32) NOT NULL,
                resource        VARCHAR(128) NOT NULL,
                evidence_json   LONGTEXT NOT NULL,
                explanation     TEXT NOT NULL,
                recommendation  TEXT NOT NULL,
                status          VARCHAR(16) NOT NULL,
                source          VARCHAR(32) NOT NULL,
                acknowledged_by VARCHAR(64) NULL,
                acknowledged_at DATETIME(6) NULL,
                resolved_by     VARCHAR(64) NULL,
                resolved_at     DATETIME(6) NULL,
                resolution_note TEXT NULL,
                INDEX ix_sec_alert_fp (fingerprint, status)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE OR REPLACE DEFINER = CURRENT_USER SQL SECURITY DEFINER
            VIEW saffron_security.audit_logs_own AS
            SELECT event_id, ts, actor, actor_role, event_type, severity,
                   database_id, resource, outcome, details_json
            FROM saffron_security.audit_logs
            WHERE actor = SUBSTRING_INDEX(SESSION_USER(), '@', 1)
            """,
            "DROP PROCEDURE IF EXISTS saffron_security.sec_append_audit",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_security.sec_append_audit(
                IN p_event_id VARCHAR(48), IN p_ts DATETIME(6), IN p_actor_role VARCHAR(32),
                IN p_event_type VARCHAR(64), IN p_severity VARCHAR(16), IN p_database_id VARCHAR(32),
                IN p_resource VARCHAR(128), IN p_outcome VARCHAR(16), IN p_details_json LONGTEXT,
                IN p_actor VARCHAR(64)
            )
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_actor VARCHAR(64);
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                IF v_caller = 'root' AND p_event_type = 'LOGIN_FAILED'
                   AND NULLIF(TRIM(COALESCE(p_actor, '')), '') IS NOT NULL THEN
                    SET v_actor = LEFT(TRIM(p_actor), 64);
                ELSE
                    SET v_actor = v_caller;
                END IF;
                INSERT INTO saffron_security.audit_logs
                    (event_id, ts, actor, actor_role, event_type, severity,
                     database_id, resource, outcome, details_json)
                VALUES
                    (p_event_id, p_ts, v_actor,
                     p_actor_role, p_event_type, p_severity, p_database_id,
                     p_resource, p_outcome, p_details_json);
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_security.sec_latest_scan_columns",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_security.sec_latest_scan_columns(IN p_db VARCHAR(32))
            SQL SECURITY DEFINER
            BEGIN
                SELECT columns_json FROM saffron_security.scan_history
                WHERE database_id = p_db ORDER BY ts DESC LIMIT 1;
            END
            """,
        ]
        for rc in roles:
            rname = rc["name"]
            db_role = rc["db_role"]
            stmts.append(f"REVOKE ALL ON saffron_security.* FROM `{db_role}`")
            principals = [f"`{db_role}`"] + [
                f"'{u['username']}'@'%'" for u in users if u["role"] == rname
            ]
            for p in principals:
                stmts.append(
                    f"GRANT EXECUTE ON PROCEDURE saffron_security.sec_append_audit TO {p}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON PROCEDURE saffron_security.sec_latest_scan_columns TO {p}"
                )
                if rname == "Admin":
                    stmts.append(f"GRANT SELECT, INSERT, UPDATE ON saffron_security.* TO {p}")
                elif rname == "Auditor":
                    stmts.append(f"GRANT SELECT ON saffron_security.* TO {p}")
                elif rname == "Analyst":
                    stmts.append(f"GRANT SELECT ON saffron_security.audit_logs_own TO {p}")
                    stmts.append(f"GRANT SELECT ON saffron_security.exposure_snapshots TO {p}")
                    stmts.append(f"GRANT SELECT ON saffron_security.exposure_card_summary TO {p}")
                elif rname == "Support":
                    stmts.append(f"GRANT SELECT ON saffron_security.audit_logs_own TO {p}")
        return stmts

    @staticmethod
    def _mysql_dt(dt: datetime) -> str:
        val = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")

    def append_audit_event(self, event: AuditEventRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "CALL saffron_security.sec_append_audit(%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        event.event_id, self._mysql_dt(event.ts), event.actor_role,
                        event.event_type, event.severity, event.database_id,
                        event.resource, event.outcome, json.dumps(event.details),
                        event.actor,
                    ),
                )
            conn.commit()
        self._with_conn(_run)

    def list_audit_events(
        self,
        *,
        actor: str | None = None,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]:
        def _run(conn):
            tbl = "saffron_security.audit_logs_own" if actor is not None else "saffron_security.audit_logs"
            clauses, params = [], []
            if actor is not None:
                clauses.append("actor = %s")
                params.append(actor)
            if event_type is not None:
                clauses.append("event_type = %s")
                params.append(event_type)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT event_id, ts, actor, actor_role, event_type, severity, "
                    f"database_id, resource, outcome, details_json "
                    f"FROM {tbl} {where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                AuditEventRecord(
                    event_id=r[0], ts=parse_dt(r[1]), actor=r[2], actor_role=r[3],
                    event_type=r[4], severity=r[5], database_id=r[6], resource=r[7],
                    outcome=r[8], details=json.loads(r[9] or "{}"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def record_scan(self, rec: ScanHistoryRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO saffron_security.scan_history "
                    "(scan_id, ts, database_id, triggered_by, table_count, column_count, tag_counts_json, columns_json) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        rec.scan_id, self._mysql_dt(rec.ts), rec.database_id, rec.triggered_by,
                        rec.table_count, rec.column_count,
                        json.dumps(rec.tag_counts), json.dumps(rec.columns),
                    ),
                )
            conn.commit()
        self._with_conn(_run)

    def get_latest_scan_columns(self, database_id: str) -> list[dict[str, Any]]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute("CALL saffron_security.sec_latest_scan_columns(%s)", (database_id,))
                row = cur.fetchone()
                while cur.nextset():
                    pass
            return json.loads(row[0] or "[]") if row else []
        return self._with_conn(_run)

    def list_scan_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[ScanHistoryRecord]:
        def _run(conn):
            where = "WHERE database_id = %s" if database_id else ""
            params: list[Any] = ([database_id] if database_id else []) + [limit]
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT scan_id, ts, database_id, triggered_by, table_count, column_count, "
                    f"tag_counts_json, columns_json FROM saffron_security.scan_history "
                    f"{where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                ScanHistoryRecord(
                    scan_id=r[0], ts=parse_dt(r[1]), database_id=r[2], triggered_by=r[3],
                    table_count=int(r[4]), column_count=int(r[5]),
                    tag_counts=json.loads(r[6] or "{}"),
                    columns=json.loads(r[7] or "[]"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def record_masking_run(self, rec: MaskingHistoryRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO saffron_security.masking_history "
                    "(run_id, ts, database_id, operation, actor, checksum_verified, residual_count, status, summary_json) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        rec.run_id, self._mysql_dt(rec.ts), rec.database_id, rec.operation,
                        rec.actor, 1 if rec.checksum_verified else 0, rec.residual_count,
                        rec.status, json.dumps(rec.summary),
                    ),
                )
            conn.commit()
        self._with_conn(_run)

    def list_masking_history(
        self, database_id: str | None = None, limit: int = 20
    ) -> list[MaskingHistoryRecord]:
        def _run(conn):
            where = "WHERE database_id = %s" if database_id else ""
            params: list[Any] = ([database_id] if database_id else []) + [limit]
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT run_id, ts, database_id, operation, actor, checksum_verified, "
                    f"residual_count, status, summary_json FROM saffron_security.masking_history "
                    f"{where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                MaskingHistoryRecord(
                    run_id=r[0], ts=parse_dt(r[1]), database_id=r[2], operation=r[3],
                    actor=r[4], checksum_verified=bool(r[5]), residual_count=int(r[6]),
                    status=r[7], summary=json.loads(r[8] or "{}"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def save_exposure_snapshot(self, snap: ExposureSnapshotRecord) -> None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO saffron_security.exposure_snapshots "
                    "(snapshot_id, ts, database_id, triggered_by, unique_cards_count, "
                    "total_occurrences, multi_location_cards_count, location_counts_json, protection_status_json) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        snap.snapshot_id, self._mysql_dt(snap.ts), snap.database_id,
                        snap.triggered_by, snap.unique_cards_count, snap.total_occurrences,
                        snap.multi_location_cards_count,
                        json.dumps(snap.location_counts),
                        json.dumps(snap.protection_status),
                    ),
                )
                if snap.cards:
                    cur.executemany(
                        "INSERT INTO saffron_security.exposure_card_summary "
                        "(snapshot_id, card_hmac, locations_json, total_occurrences, protection_status) "
                        "VALUES (%s, %s, %s, %s, %s)",
                        [
                            (
                                snap.snapshot_id, c.card_hmac,
                                json.dumps(c.locations), c.total_occurrences,
                                c.protection_status,
                            )
                            for c in snap.cards
                        ],
                    )
            conn.commit()
        self._with_conn(_run)

    def get_latest_exposure_snapshot(
        self, database_id: str | None = None
    ) -> ExposureSnapshotRecord | None:
        snaps = self.list_exposure_snapshots(database_id=database_id, limit=1)
        if not snaps:
            return None
        snap = snaps[0]
        def _load_cards(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT card_hmac, locations_json, total_occurrences, protection_status "
                    "FROM saffron_security.exposure_card_summary "
                    "WHERE snapshot_id = %s ORDER BY total_occurrences DESC",
                    (snap.snapshot_id,),
                )
                return [
                    ExposureCardRecord(
                        card_hmac=r[0], locations=json.loads(r[1] or "{}"),
                        total_occurrences=int(r[2]), protection_status=r[3],
                    )
                    for r in cur.fetchall()
                ]
        snap.cards = self._with_conn(_load_cards)
        return snap

    def list_exposure_snapshots(
        self, database_id: str | None = None, limit: int = 10
    ) -> list[ExposureSnapshotRecord]:
        def _run(conn):
            where = "WHERE database_id = %s" if database_id else ""
            params: list[Any] = ([database_id] if database_id else []) + [limit]
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT snapshot_id, ts, database_id, triggered_by, unique_cards_count, "
                    f"total_occurrences, multi_location_cards_count, location_counts_json, protection_status_json "
                    f"FROM saffron_security.exposure_snapshots {where} ORDER BY ts DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [
                ExposureSnapshotRecord(
                    snapshot_id=r[0], ts=parse_dt(r[1]), database_id=r[2], triggered_by=r[3],
                    unique_cards_count=int(r[4]), total_occurrences=int(r[5]),
                    multi_location_cards_count=int(r[6]),
                    location_counts=json.loads(r[7] or "{}"),
                    protection_status=json.loads(r[8] or "{}"),
                )
                for r in rows
            ]
        return self._with_conn(_run)

    def upsert_alert(self, alert: SecurityAlertRecord) -> SecurityAlertRecord:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT alert_id, severity FROM saffron_security.security_alerts "
                    "WHERE fingerprint = %s AND status <> 'RESOLVED' LIMIT 1",
                    (alert.fingerprint,),
                )
                row = cur.fetchone()
                if row:
                    existing_id, existing_sev = row
                    new_sev = alert.severity if _sev_rank(alert.severity) < _sev_rank(existing_sev) else existing_sev
                    cur.execute(
                        "UPDATE saffron_security.security_alerts "
                        "SET updated_at=%s, severity=%s, evidence_json=%s, explanation=%s, recommendation=%s "
                        "WHERE alert_id=%s",
                        (
                            self._mysql_dt(alert.updated_at), new_sev,
                            json.dumps(alert.evidence), alert.explanation,
                            alert.recommendation, existing_id,
                        ),
                    )
                    conn.commit()
                    alert.alert_id = existing_id
                    alert.severity = new_sev
                    return alert
                cur.execute(
                    "INSERT INTO saffron_security.security_alerts "
                    "(alert_id, fingerprint, created_at, updated_at, severity, title, database_id, "
                    "resource, evidence_json, explanation, recommendation, status, source) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    (
                        alert.alert_id, alert.fingerprint,
                        self._mysql_dt(alert.created_at), self._mysql_dt(alert.updated_at),
                        alert.severity, alert.title, alert.database_id, alert.resource,
                        json.dumps(alert.evidence), alert.explanation, alert.recommendation,
                        alert.status, alert.source,
                    ),
                )
            conn.commit()
            return alert
        return self._with_conn(_run)

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[SecurityAlertRecord]:
        def _run(conn):
            clauses, params = [], []
            if severity is not None:
                clauses.append("severity = %s")
                params.append(severity)
            if status is not None:
                clauses.append("status = %s")
                params.append(status)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            with conn.cursor() as cur:
                cur.execute(
                    f"SELECT alert_id, fingerprint, created_at, updated_at, severity, title, "
                    f"database_id, resource, evidence_json, explanation, recommendation, status, "
                    f"source, acknowledged_by, acknowledged_at, resolved_by, resolved_at, resolution_note "
                    f"FROM saffron_security.security_alerts {where} "
                    f"ORDER BY CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END, "
                    f"updated_at DESC LIMIT %s",
                    params,
                )
                rows = cur.fetchall()
            return [_row_to_alert(r) for r in rows]
        return self._with_conn(_run)

    def get_alert(self, alert_id: str) -> SecurityAlertRecord | None:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT alert_id, fingerprint, created_at, updated_at, severity, title, "
                    "database_id, resource, evidence_json, explanation, recommendation, status, "
                    "source, acknowledged_by, acknowledged_at, resolved_by, resolved_at, resolution_note "
                    "FROM saffron_security.security_alerts WHERE alert_id = %s",
                    (alert_id,),
                )
                row = cur.fetchone()
            return _row_to_alert(row) if row else None
        return self._with_conn(_run)

    def update_alert_status(
        self,
        alert_id: str,
        *,
        status: str,
        actor: str,
        note: str | None = None,
    ) -> SecurityAlertRecord:
        def _run(conn):
            now = self._mysql_dt(utc_now())
            with conn.cursor() as cur:
                if status == "ACKNOWLEDGED":
                    cur.execute(
                        "UPDATE saffron_security.security_alerts "
                        "SET status=%s, updated_at=%s, acknowledged_by=%s, acknowledged_at=%s "
                        "WHERE alert_id=%s",
                        (status, now, actor, now, alert_id),
                    )
                elif status == "RESOLVED":
                    cur.execute(
                        "UPDATE saffron_security.security_alerts "
                        "SET status=%s, updated_at=%s, resolved_by=%s, resolved_at=%s, resolution_note=%s "
                        "WHERE alert_id=%s",
                        (status, now, actor, now, note, alert_id),
                    )
                else:
                    raise ValueError(f"Unsupported alert status: {status}")
                if cur.rowcount == 0:
                    raise KeyError(f"Alert not found: {alert_id}")
            conn.commit()
            updated = self.get_alert(alert_id)
            assert updated is not None
            return updated
        return self._with_conn(_run)

    def create_break_glass_request(
        self,
        *,
        request_id: str,
        requesting_user: str,
        database_id: str,
        table_name: str,
        column_name: str,
        justification: str,
    ) -> BreakGlassRequestRecord:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "CALL saffron_masking.bg_submit_request(%s, %s, %s, %s, %s)",
                    (request_id, database_id, table_name, column_name, justification),
                )
            conn.commit()
            rec = self.get_break_glass_request(request_id)
            assert rec is not None
            return rec
        return self._with_conn(_run)

    def list_break_glass_requests(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassRequestRecord]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "CALL saffron_masking.bg_list_requests(%s, %s, %s)",
                    (requesting_user, status, limit),
                )
                rows = cur.fetchall()
                while cur.nextset():
                    pass
                return [_row_to_bg_req(r) for r in rows]
        return self._with_conn(_run)

    def get_break_glass_request(
        self, request_id: str
    ) -> BreakGlassRequestRecord | None:
        reqs = self.list_break_glass_requests(limit=500)
        return next((r for r in reqs if r.request_id == request_id), None)

    def decide_break_glass_request(
        self,
        *,
        request_id: str,
        approver: str,
        approve: bool,
        duration_minutes: int | None = None,
        decision_note: str | None = None,
        grant_id: str | None = None,
    ) -> tuple[BreakGlassRequestRecord, BreakGlassGrantRecord | None]:
        gid = grant_id or new_id("BGG")
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "CALL saffron_masking.bg_decide_request(%s, %s, %s, %s, %s)",
                    (request_id, 1 if approve else 0, duration_minutes or 0, decision_note or "", gid),
                )
            conn.commit()
        self._with_conn(_run)
        req = self.get_break_glass_request(request_id)
        assert req is not None
        grant = None
        if approve:
            grants = [g for g in self.list_break_glass_grants(limit=200) if g.request_id == request_id]
            grant = grants[0] if grants else None
        return req, grant

    def revoke_break_glass_grant(
        self, *, grant_id: str, revoker: str
    ) -> BreakGlassGrantRecord:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute("CALL saffron_masking.bg_revoke_grant(%s)", (grant_id,))
            conn.commit()
        self._with_conn(_run)
        grants = [g for g in self.list_break_glass_grants(limit=500) if g.grant_id == grant_id]
        if not grants:
            raise KeyError(f"Grant not found: {grant_id}")
        return grants[0]

    def list_break_glass_grants(
        self,
        *,
        requesting_user: str | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[BreakGlassGrantRecord]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "CALL saffron_masking.bg_list_grants(%s, %s, %s)",
                    (requesting_user, status, limit),
                )
                rows = cur.fetchall()
                while cur.nextset():
                    pass
            conn.commit()
            return [_row_to_bg_grant(r) for r in rows]
        return self._with_conn(_run)

    def sync_expired_grants(self) -> list[BreakGlassGrantRecord]:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute("CALL saffron_masking.bg_sync_expired_grants()")
                rows = cur.fetchall()
                while cur.nextset():
                    pass
            conn.commit()
            return [_row_to_bg_grant(r) for r in rows]
        return self._with_conn(_run)

    def is_break_glass_active(
        self, *, username: str, table_name: str, column_name: str
    ) -> bool:
        def _run(conn):
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT saffron_masking.bg_is_active_for(%s, %s, %s)",
                    (username, table_name, column_name),
                )
                row = cur.fetchone()
                return bool(row[0]) if row else False
        return self._with_conn(_run)


def _row_to_alert(r: tuple[Any, ...]) -> SecurityAlertRecord:
    return SecurityAlertRecord(
        alert_id=r[0],
        fingerprint=r[1],
        created_at=parse_dt(r[2]),
        updated_at=parse_dt(r[3]),
        severity=r[4],
        title=r[5],
        database_id=r[6],
        resource=r[7],
        evidence=json.loads(r[8] or "{}"),
        explanation=r[9],
        recommendation=r[10],
        status=r[11],
        source=r[12],
        acknowledged_by=r[13],
        acknowledged_at=parse_dt(r[14]) if r[14] else None,
        resolved_by=r[15],
        resolved_at=parse_dt(r[16]) if r[16] else None,
        resolution_note=r[17],
    )


def _row_to_bg_req(r: tuple[Any, ...]) -> BreakGlassRequestRecord:
    return BreakGlassRequestRecord(
        request_id=r[0],
        requesting_user=r[1],
        database_id=r[2],
        table_name=r[3],
        column_name=r[4],
        justification=r[5],
        status=r[6],
        requested_at=parse_dt(r[7]),
        decided_by=r[8],
        decided_at=parse_dt(r[9]) if r[9] else None,
        decision_note=r[10],
    )


def _row_to_bg_grant(r: tuple[Any, ...]) -> BreakGlassGrantRecord:
    return BreakGlassGrantRecord(
        grant_id=r[0],
        request_id=r[1],
        requesting_user=r[2],
        approving_admin=r[3],
        database_id=r[4],
        table_name=r[5],
        column_name=r[6],
        justification=r[7],
        created_at=parse_dt(r[8]),
        expires_at=parse_dt(r[9]),
        grant_status=r[10],
        revoked_by=r[11],
        revoked_at=parse_dt(r[12]) if r[12] else None,
    )
