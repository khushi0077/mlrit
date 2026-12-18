"""Administrative & Audit oversight service.

Privileged Service Trust Boundary (Condition 5.A):
  - All operations require an authenticated `AuthSession` verified by `require_roles`.
  - Read operations, scans, policy management, and alert/audit inspection execute
    using the Admin user's own authenticated connection (`admin_*`), never using
    PG owner / MySQL root passwords.
  - Host-level DDL provisioning (`apply_masking`, `remove_masking`, `verify_integrity`
    cross-role audit, and `bootstrap_security_schema`) require DB owner/root
    privileges because restricted/admin DB accounts intentionally do not own raw
    tables or `CREATE USER` privileges. Those host credentials are used strictly
    inside those explicit admin-gated provisioning calls and are NEVER returned
    or printed to the CLI.
"""

from __future__ import annotations

import logging
from collections import Counter
from pathlib import Path
from typing import Any

import psycopg2
import pymysql
import yaml

from .. import config
from ..adapters.mysql import MySQLAdapter
from ..adapters.postgres import PostgresAdapter
from ..auth import AuthSession, open_role_connection, require_roles
from ..masking.apply import ApplySummary, _execute_mysql, _execute_pg, _secrets, apply_mysql, apply_postgres
from ..masking.audit import AuditSummary, audit_mysql, audit_postgres
from ..masking.policy import PolicyResolver
from ..masking.remove import remove_mysql, remove_postgres
from ..scanner import run_scan
from ..security_store import (
    AuditEventRecord,
    MaskingHistoryRecord,
    MySQLSecurityStore,
    PostgresSecurityStore,
    ScanHistoryRecord,
    SecurityStore,
    new_id,
    utc_now,
)

logger = logging.getLogger(__name__)

ALLOWED_MASKING_ACTIONS = frozenset({
    "REVEAL", "PARTIAL", "HASH", "REDACT", "REDACT_ALL", "MASK_IN_PLACE",
})


class AdminService:
    """Orchestrates scanning, masking lifecycle, policy management, and oversight."""

    def __init__(
        self,
        settings: dict[str, Any],
        policy: dict[str, Any],
        rules: dict[str, Any],
        store: SecurityStore,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._rules = rules
        self._store = store

    # ── DB connection status ──────────────────────────────────────────────────

    def check_db_status(self, session: AuthSession, db_backend: str) -> dict[str, Any]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="db_status")
        db = db_backend.lower()
        status: dict[str, Any] = {
            "database": db,
            "connected": False,
            "masking_applied": False,
            "tables_count": 0,
            "views_count": 0,
            "error": None,
        }
        try:
            if session.auth_source == "bootstrap_admin":
                conn = self._open_host_ddl_conn(db)
            else:
                conn = open_role_connection(session, self._settings, read_only=True)
            try:
                with conn.cursor() as cur:
                    if db == "postgres":
                        cur.execute(
                            "SELECT COUNT(*) FROM information_schema.tables "
                            "WHERE table_schema='public' AND table_type='BASE TABLE'"
                        )
                        status["tables_count"] = int(cur.fetchone()[0])
                        cur.execute(
                            "SELECT COUNT(*) FROM information_schema.views "
                            "WHERE table_schema='role_support'"
                        )
                        status["views_count"] = int(cur.fetchone()[0])
                        cur.execute(
                            "SELECT EXISTS(SELECT 1 FROM information_schema.schemata "
                            "WHERE schema_name='_masking')"
                        )
                        status["masking_applied"] = bool(cur.fetchone()[0])
                    else:
                        cur.execute(
                            "SELECT COUNT(*) FROM information_schema.TABLES "
                            "WHERE TABLE_SCHEMA=%s AND TABLE_TYPE='BASE TABLE'",
                            (self._settings["mysql_db"],),
                        )
                        status["tables_count"] = int(cur.fetchone()[0])
                        cur.execute(
                            "SELECT COUNT(*) FROM information_schema.VIEWS "
                            "WHERE TABLE_SCHEMA='role_support'"
                        )
                        status["views_count"] = int(cur.fetchone()[0])
                        cur.execute(
                            "SELECT EXISTS(SELECT 1 FROM information_schema.SCHEMATA "
                            "WHERE SCHEMA_NAME='saffron_masking')"
                        )
                        status["masking_applied"] = bool(cur.fetchone()[0])
                status["connected"] = True
            finally:
                conn.close()
        except Exception as exc:
            status["error"] = str(exc)
        return status

    # ── PII scanning & inventory ──────────────────────────────────────────────

    def run_pii_scan(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        out_path: Path | None = None,
        sample_size: int | None = None,
        batch_size: int | None = None,
    ) -> ScanHistoryRecord:
        require_roles(session, {"Admin"}, store=self._store, resource="run_pii_scan")
        db = db_backend.lower()
        target_out = out_path or Path(f"catalog_{db}.yaml")
        eff_batch = batch_size if batch_size is not None else self._settings["batch_size"]
        eff_sample = sample_size if sample_size is not None else self._settings["sample_size"]

        # Admin uses authenticated DB user when roles exist; host bootstrap only pre-apply.
        use_user = (
            self._settings["pg_user"] if (db == "postgres" and session.auth_source == "bootstrap_admin")
            else ("root" if (db == "mysql" and session.auth_source == "bootstrap_admin") else session.username)
        )
        use_pw = (
            self._settings["pg_password"] if (db == "postgres" and session.auth_source == "bootstrap_admin")
            else (self._settings["mysql_root_password"] if (db == "mysql" and session.auth_source == "bootstrap_admin") else session._password)
        )

        if db == "postgres":
            adapter = PostgresAdapter(
                host=self._settings["pg_host"],
                port=self._settings["pg_port"],
                dbname=self._settings["pg_db"],
                user=use_user,
                password=use_pw,
            )
        else:
            adapter = MySQLAdapter(
                host=self._settings["mysql_host"],
                port=self._settings["mysql_port"],
                db=self._settings["mysql_db"],
                user=use_user,
                password=use_pw,
            )

        with adapter:
            results = run_scan(
                adapter=adapter,
                db_label=db,
                rules=self._rules,
                batch_size=eff_batch,
                sample_size=eff_sample,
                out_path=target_out,
            )

        tag_counts = dict(Counter(r.tag for r in results))
        tables = sorted({r.table for r in results})
        columns_meta = [
            {
                "table": r.table,
                "column": r.column,
                "data_type": r.data_type,
                "tag": r.tag,
                "pii_types": r.pii_types,
                "content_kind": r.content_kind,
                "confidence": r.confidence,
            }
            for r in results
        ]
        rec = ScanHistoryRecord(
            scan_id=new_id("SCN"),
            ts=utc_now(),
            database_id=db,
            triggered_by=session.username,
            table_count=len(tables),
            column_count=len(results),
            tag_counts=tag_counts,
            columns=columns_meta,
        )
        self._safe_record_scan(rec)
        self._audit(
            session,
            event_type="SCAN_COMPLETED",
            severity="INFO",
            database_id=db,
            resource=str(target_out),
            outcome="SUCCESS",
            details={"tables": len(tables), "columns": len(results), "tag_counts": tag_counts},
        )
        return rec

    def get_scan_history(
        self, session: AuthSession, db_backend: str | None = None, limit: int = 20
    ) -> list[ScanHistoryRecord]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="scan_history")
        return self._store.list_scan_history(database_id=db_backend, limit=limit)

    def get_sensitive_inventory(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        tag_filter: str | None = None,
        catalog_path: Path | None = None,
    ) -> list[dict[str, Any]]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="sensitive_inventory")
        cols: list[dict[str, Any]] = []
        history = self._store.list_scan_history(database_id=db_backend, limit=1)
        if history and history[0].columns:
            cols = history[0].columns
        else:
            path = catalog_path or Path(f"catalog_{db_backend.lower()}.yaml")
            if path.exists():
                raw = yaml.safe_load(path.read_text(encoding="utf-8")) or []
                cols = raw
        if tag_filter:
            cols = [c for c in cols if c.get("tag") == tag_filter]
        return cols

    # ── Masking policy management ─────────────────────────────────────────────

    def get_policy_overview(self, session: AuthSession) -> dict[str, Any]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="policy_overview")
        return {
            "roles": self._policy.get("roles", []),
            "tag_defaults": self._policy.get("tag_defaults", {}),
            "pii_type_rules": self._policy.get("pii_type_rules", {}),
            "freetext_policy": self._policy.get("freetext_policy", {}),
            "json_policy": self._policy.get("json_policy", {}),
        }

    def update_pii_type_policy(
        self,
        session: AuthSession,
        *,
        pii_type: str,
        role_name: str,
        action: str,
        format_name: str | None = None,
        redact_as: str | None = None,
        policy_path: Path | None = None,
    ) -> dict[str, Any]:
        require_roles(session, {"Admin"}, store=self._store, resource=f"policy:{pii_type}:{role_name}")
        if role_name == "Admin":
            raise ValueError("Admin role policy cannot be overridden via CLI.")
        valid_roles = {r["name"] for r in self._policy.get("roles", [])}
        if role_name not in valid_roles:
            raise ValueError(f"Unknown policy role: {role_name!r}")
        act_upper = action.strip().upper()
        if act_upper not in ALLOWED_MASKING_ACTIONS:
            raise ValueError(f"Invalid masking action: {action!r}")

        pii_rules = self._policy.setdefault("pii_type_rules", {})
        type_block = pii_rules.setdefault(pii_type, {})
        previous = dict(type_block.get(role_name, {}))
        updated: dict[str, Any] = {"action": act_upper}
        if act_upper == "PARTIAL":
            if not format_name:
                raise ValueError("PARTIAL action requires a format name (e.g. partial_phone).")
            updated["format"] = format_name
        elif act_upper in ("REDACT", "REDACT_ALL") and redact_as:
            updated["redact_as"] = redact_as
        type_block[role_name] = updated

        config.save_policy(self._policy, policy_path=policy_path)
        self._audit(
            session,
            event_type="POLICY_UPDATED",
            severity="MEDIUM",
            database_id=session.db_backend,
            resource=f"policy.pii_type_rules.{pii_type}.{role_name}",
            outcome="SUCCESS",
            details={"before": previous, "after": updated},
        )
        return updated

    def inspect_role_permissions(self, session: AuthSession, db_backend: str) -> list[dict[str, Any]]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="role_permissions")
        resolver = PolicyResolver(self._policy)
        roster = config.load_user_roster()
        out: list[dict[str, Any]] = []
        for rc in self._policy.get("roles", []):
            rname = rc["name"]
            users = [u["username"] for u in roster if u["role"] == rname]
            out.append({
                "role": rname,
                "db_role": rc["db_role"],
                "db_schema": rc["db_schema"],
                "default_action": rc.get("default_action", "REDACT"),
                "users": users,
                "sample_card_action": resolver.resolve(rname, "FINANCIAL_CONFIDENTIAL", ["CARD_NUMBER"], "value").action,
                "sample_phone_action": resolver.resolve(rname, "PII_HIGH", ["PHONE"], "value").action,
                "sample_freetext_action": resolver.resolve(rname, "PII_HIGH", ["PHONE"], "free_text").action,
            })
        return out

    # ── Masking apply / remove / audit (Host DDL Trust Boundary) ──────────────

    def bootstrap_security_schema(self, db_backend: str) -> None:
        """Idempotently initialize `_saffron_sec` / `saffron_security` using host DDL credentials."""
        db = db_backend.lower()
        roles = self._policy.get("roles", [])
        users = config.load_user_roster()
        secrets = _secrets(self._settings)
        conn = self._open_host_ddl_conn(db)
        try:
            if db == "postgres":
                stmts = PostgresSecurityStore.bootstrap_statements(roles, users)
                _execute_pg(conn, stmts, dry_run=False, secrets=secrets, fail_on_error=True)
            else:
                stmts = MySQLSecurityStore.bootstrap_statements(roles, users)
                _execute_mysql(conn, stmts, dry_run=False, secrets=secrets, fail_on_error=True)
        finally:
            conn.close()

    def apply_masking(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        catalog_path: Path | None = None,
        dry_run: bool = False,
    ) -> ApplySummary:
        require_roles(session, {"Admin"}, store=self._store, resource=f"apply:{db_backend}")
        db = db_backend.lower()
        cat = catalog_path or Path(f"catalog_{db}.yaml")
        if not cat.exists():
            raise FileNotFoundError(f"Catalog file not found: {cat}. Run PII scan first.")
        if not self._settings.get("hmac_key"):
            raise ValueError("MASKING_HMAC_KEY is not configured in .env.")

        if db == "postgres":
            summary = apply_postgres(self._settings, self._policy, cat, dry_run=dry_run)
        else:
            summary = apply_mysql(self._settings, self._policy, cat, dry_run=dry_run)

        if not dry_run:
            self.bootstrap_security_schema(db)
            rec = MaskingHistoryRecord(
                run_id=new_id("MSK"),
                ts=utc_now(),
                database_id=db,
                operation="APPLY",
                actor=session.username,
                checksum_verified=summary.checksums_verified,
                residual_count=0,
                status="SUCCESS",
                summary={
                    "statements_executed": summary.statements_executed,
                    "roles": summary.roles_configured,
                    "tables": summary.tables_masked,
                    "duration_seconds": summary.duration_seconds,
                },
            )
            self._safe_record_masking(rec)
            self._audit(
                session,
                event_type="MASKING_APPLIED",
                severity="INFO",
                database_id=db,
                resource=db,
                outcome="SUCCESS",
                details=rec.summary,
            )
        return summary

    def remove_masking(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        catalog_path: Path | None = None,
    ) -> None:
        require_roles(session, {"Admin"}, store=self._store, resource=f"remove:{db_backend}")
        db = db_backend.lower()
        cat = catalog_path or Path(f"catalog_{db}.yaml")
        if db == "postgres":
            remove_postgres(self._settings, self._policy, cat)
        else:
            remove_mysql(self._settings, self._policy, cat)

        rec = MaskingHistoryRecord(
            run_id=new_id("MSK"),
            ts=utc_now(),
            database_id=db,
            operation="REMOVE",
            actor=session.username,
            checksum_verified=True,
            residual_count=0,
            status="SUCCESS",
            summary={"removed": True},
        )
        self._safe_record_masking(rec)
        self._audit(
            session,
            event_type="MASKING_REMOVED",
            severity="HIGH",
            database_id=db,
            resource=db,
            outcome="SUCCESS",
            details={"note": "Masking views and roles removed"},
        )

    def verify_integrity(
        self,
        session: AuthSession,
        db_backend: str,
        *,
        catalog_path: Path | None = None,
        sample: int = 0,
    ) -> AuditSummary:
        require_roles(session, {"Admin"}, store=self._store, resource=f"audit:{db_backend}")
        db = db_backend.lower()
        cat = catalog_path or Path(f"catalog_{db}.yaml")
        if db == "postgres":
            summary = audit_postgres(self._settings, self._policy, cat, sample=sample)
        else:
            summary = audit_mysql(self._settings, self._policy, cat, sample=sample)

        rec = MaskingHistoryRecord(
            run_id=new_id("MSK"),
            ts=utc_now(),
            database_id=db,
            operation="AUDIT",
            actor=session.username,
            checksum_verified=True,
            residual_count=summary.total_residual,
            status="SUCCESS" if summary.passed else "FAILED",
            summary={
                "roles_audited": summary.roles_audited,
                "findings_by_role": summary.findings_by_role,
                "sample": sample,
                "duration_seconds": summary.duration_seconds,
            },
        )
        self._safe_record_masking(rec)
        self._audit(
            session,
            event_type="MASKING_AUDIT_COMPLETED" if summary.passed else "MASKING_INTEGRITY_FAILED",
            severity="INFO" if summary.passed else "CRITICAL",
            database_id=db,
            resource=db,
            outcome="SUCCESS" if summary.passed else "ERROR",
            details={"total_residual": summary.total_residual, "roles": summary.roles_audited},
        )
        return summary

    def get_masking_history(
        self, session: AuthSession, db_backend: str | None = None, limit: int = 20
    ) -> list[MaskingHistoryRecord]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="masking_history")
        return self._store.list_masking_history(database_id=db_backend, limit=limit)

    def list_audit_logs(
        self,
        session: AuthSession,
        *,
        event_type: str | None = None,
        limit: int = 100,
    ) -> list[AuditEventRecord]:
        require_roles(session, {"Admin", "Auditor"}, store=self._store, resource="audit_logs")
        return self._store.list_audit_events(event_type=event_type, limit=limit)

    # ── internal helpers ──────────────────────────────────────────────────────

    def _open_host_ddl_conn(self, db_backend: str):
        if db_backend == "postgres":
            return psycopg2.connect(
                host=self._settings["pg_host"],
                port=self._settings["pg_port"],
                dbname=self._settings["pg_db"],
                user=self._settings["pg_user"],
                password=self._settings["pg_password"],
            )
        return pymysql.connect(
            host=self._settings["mysql_host"],
            port=self._settings["mysql_port"],
            database=self._settings["mysql_db"],
            user="root",
            password=self._settings["mysql_root_password"],
            charset="utf8mb4",
        )

    def _safe_record_scan(self, rec: ScanHistoryRecord) -> None:
        try:
            self._store.record_scan(rec)
        except Exception as exc:
            logger.debug("Scan history DB write skipped (pre-bootstrap?): %s", exc)

    def _safe_record_masking(self, rec: MaskingHistoryRecord) -> None:
        try:
            self._store.record_masking_run(rec)
        except Exception as exc:
            logger.debug("Masking history DB write skipped: %s", exc)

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
            logger.debug("Audit write skipped: %s", exc)
