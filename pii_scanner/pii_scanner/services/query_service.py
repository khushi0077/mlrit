"""Role-scoped query services for Analyst (guarded masked SQL) and Support.

Security boundary:
  - Analyst SQL queries execute strictly over the authenticated Analyst user's
    read-only DB connection scoped to `role_analyst`, AND pass `SQLGuard`
    before reaching the database.
  - Support record lookups execute strictly over the authenticated Support user's
    read-only DB connection scoped to `role_support`, with zero arbitrary SQL path.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..auth import AuthSession, open_role_connection, require_roles
from ..masking.generators.base import PK_MAP
from ..masking.policy import PolicyResolver
from ..security_store import AuditEventRecord, SecurityStore, new_id, utc_now

logger = logging.getLogger(__name__)


class SQLValidationError(Exception):
    """Raised when an Analyst SQL query violates read-only masking guardrails."""


@dataclass
class QueryResult:
    columns: list[str]
    rows: list[tuple[Any, ...]]
    truncated: bool
    duration_ms: float
    active_break_glass_columns: list[str] | None = None


_FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|GRANT|REVOKE|"
    r"COPY|CALL|DO|SET|EXECUTE|PREPARE|DEALLOCATE|MERGE|REPLACE|LOCK|"
    r"UNLOCK|LOAD|INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE|SLEEP|PG_SLEEP|"
    r"PG_SLEEP_FOR|BENCHMARK|PG_READ_FILE|LO_IMPORT|DBLINK|WAITFOR)\b",
    re.IGNORECASE,
)

_FORBIDDEN_SCHEMA_RE = re.compile(
    r"(?:\b(?:public|saffron_bank|_masking|saffron_masking|_saffron_sec|"
    r"saffron_security|role_admin|role_support|role_auditor|pg_catalog|"
    r"information_schema|mysql|performance_schema|sys)\s*\."
    r"|\bpg_roles\b|\bpg_auth_members\b|\bpg_shadow\b|\bpg_user\b)",
    re.IGNORECASE,
)


class SQLGuard:
    """Validates Analyst SQL queries to prevent stacked statements or schema bypass."""

    @staticmethod
    def validate_analyst_sql(sql: str) -> str:
        raw = (sql or "").strip()
        if not raw:
            raise SQLValidationError("SQL query cannot be empty.")

        # Strip single optional trailing semicolon
        cleaned = raw[:-1].strip() if raw.endswith(";") else raw
        if not cleaned:
            raise SQLValidationError("SQL query cannot be empty.")

        # Reject PostgreSQL dollar-quoted strings outright in Analyst console
        if re.search(r"\$[A-Za-z_0-9]*\$", cleaned):
            raise SQLValidationError("Dollar-quoted strings are not allowed in the Analyst console.")

        # Block comments & stacked statements outside quoted string literals
        stripped_literals = re.sub(r"'(?:\\.|''|[^'\\])*'", "''", cleaned)
        if "'" in re.sub(r"''", "", stripped_literals):
            raise SQLValidationError("Unterminated or malformed SQL string literal.")
        if ";" in stripped_literals:
            raise SQLValidationError("Multiple / stacked SQL statements are not allowed.")
        if "--" in stripped_literals or "/*" in stripped_literals or "*/" in stripped_literals or "#" in stripped_literals:
            raise SQLValidationError("SQL comments are not allowed in the Analyst console.")

        if not re.match(r"^\s*(?:SELECT|WITH)\b", stripped_literals, re.IGNORECASE):
            raise SQLValidationError("Only read-only SELECT / WITH queries are permitted.")

        kw_match = _FORBIDDEN_KEYWORDS_RE.search(stripped_literals)
        if kw_match:
            raise SQLValidationError(f"Forbidden SQL keyword detected: {kw_match.group(0).upper()}")

        unquoted_identifiers = stripped_literals.replace('"', "").replace("`", "")
        schema_match = _FORBIDDEN_SCHEMA_RE.search(unquoted_identifiers)
        if schema_match:
            raise SQLValidationError(
                f"Direct schema or catalog access is forbidden: {schema_match.group(0)}"
            )

        return cleaned


class QueryService:
    """Executes role-scoped queries for Analyst and Support sessions."""

    def __init__(
        self,
        settings: dict[str, Any],
        policy: dict[str, Any],
        store: SecurityStore,
        *,
        conn_provider=None,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._store = store
        self._conn_provider = conn_provider

    def list_permitted_views(
        self,
        session: AuthSession,
        *,
        catalog_path: Path | None = None,
    ) -> list[dict[str, Any]]:
        """List tables and effective per-column policy for the caller's role."""
        require_roles(
            session, {"Analyst", "Support", "Auditor"},
            store=self._store, resource="list_permitted_views",
        )
        cat_file = catalog_path or Path(f"catalog_{session.db_backend}.yaml")
        entries = self._load_catalog_entries(cat_file)
        resolver = PolicyResolver(self._policy)

        tables: dict[str, list[dict[str, Any]]] = {}
        for e in entries:
            act = resolver.resolve(
                session.role, e["tag"], e.get("pii_types") or [], e.get("content_kind", "value")
            )
            tables.setdefault(e["table"], []).append({
                "column": e["column"],
                "data_type": e["data_type"],
                "tag": e["tag"],
                "effective_action": act.action,
                "format": act.format,
            })

        return [
            {
                "table": tbl,
                "schema": session.db_schema,
                "columns": sorted(cols, key=lambda c: c["column"]),
            }
            for tbl, cols in sorted(tables.items())
        ]

    # ── Analyst SQL Console ───────────────────────────────────────────────────

    def execute_analyst_sql(
        self,
        session: AuthSession,
        sql: str,
        *,
        max_rows: int = 100,
    ) -> QueryResult:
        require_roles(session, {"Analyst"}, store=self._store, resource="analyst_sql")
        try:
            validated_sql = SQLGuard.validate_analyst_sql(sql)
        except SQLValidationError as exc:
            self._audit(
                session,
                event_type="SUSPICIOUS_SQL_ATTEMPT",
                severity="HIGH",
                resource=session.db_schema,
                outcome="DENIED",
                details={"reason": str(exc), "sql_preview": (sql or "")[:120]},
            )
            raise

        capped = max(1, min(int(max_rows), 500))
        t0 = time.perf_counter()
        conn = self._open_conn(session, schema_only=True)
        try:
            with conn.cursor() as cur:
                cur.execute(validated_sql)
                col_names = [d[0] for d in (cur.description or [])]
                fetched = cur.fetchmany(capped + 1)
                truncated = len(fetched) > capped
                rows = [tuple(r) for r in fetched[:capped]]
        except Exception as exc:
            self._audit(
                session,
                event_type="QUERY_FAILED",
                severity="MEDIUM",
                resource=session.db_schema,
                outcome="ERROR",
                details={"error": str(exc)[:160]},
            )
            raise
        finally:
            conn.close()

        dur_ms = round((time.perf_counter() - t0) * 1000, 2)
        self._audit(
            session,
            event_type="QUERY_EXECUTED",
            severity="INFO",
            resource=session.db_schema,
            outcome="SUCCESS",
            details={"row_count": len(rows), "truncated": truncated, "duration_ms": dur_ms},
        )
        return QueryResult(
            columns=col_names,
            rows=rows,
            truncated=truncated,
            duration_ms=dur_ms,
        )

    def get_own_audit_trail(
        self, session: AuthSession, *, limit: int = 50
    ) -> list[AuditEventRecord]:
        require_roles(
            session, {"Analyst", "Support"},
            store=self._store, resource="own_audit_trail",
        )
        return self._store.list_audit_events(actor=session.username, limit=limit)

    # ── Support Curated Views & Case Lookup ───────────────────────────────────

    def lookup_support_customer(
        self, session: AuthSession, customer_id: str
    ) -> dict[str, QueryResult]:
        require_roles(session, {"Support"}, store=self._store, resource="support_customer_lookup")
        cid = (customer_id or "").strip()
        if not cid:
            raise ValueError("customer_id is required.")

        queries = {
            "customers": (f"SELECT * FROM {self._q_tbl(session, 'customers')} WHERE customer_id = %s LIMIT 5", (cid,)),
            "accounts": (f"SELECT * FROM {self._q_tbl(session, 'accounts')} WHERE customer_id = %s LIMIT 20", (cid,)),
            "cards": (
                f"SELECT * FROM {self._q_tbl(session, 'cards')} WHERE "
                + ('"CUSTOMER_ID"' if session.db_backend == "postgres" else "`CUSTOMER_ID`")
                + " = %s LIMIT 20",
                (cid,),
            ),
            "support_tickets": (
                f"SELECT * FROM {self._q_tbl(session, 'support_tickets')} WHERE customer_id = %s LIMIT 20",
                (cid,),
            ),
        }
        out: dict[str, QueryResult] = {}
        conn = self._open_conn(session, schema_only=False)
        try:
            for tbl, (q, params) in queries.items():
                t0 = time.perf_counter()
                with conn.cursor() as cur:
                    cur.execute(q, params)
                    cols = [d[0] for d in (cur.description or [])]
                    rows = [tuple(r) for r in cur.fetchall()]
                active_bg = [
                    c for c in cols
                    if self._is_bg_active_safe(session.username, tbl, c)
                ]
                out[tbl] = QueryResult(
                    columns=cols,
                    rows=rows,
                    truncated=False,
                    duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                    active_break_glass_columns=active_bg,
                )
        finally:
            conn.close()

        self._detect_and_audit_expired_access(session, list(queries.keys()))
        self._audit(
            session,
            event_type="SUPPORT_CASE_VIEWED",
            severity="INFO",
            resource="customers",
            outcome="SUCCESS",
            details={"customer_id": cid},
        )
        return out

    def browse_support_table(
        self,
        session: AuthSession,
        table_name: str,
        *,
        limit: int = 25,
        offset: int = 0,
    ) -> QueryResult:
        require_roles(session, {"Support"}, store=self._store, resource=f"support_view:{table_name}")
        if table_name not in PK_MAP:
            raise ValueError(f"Unknown or unpermitted support table: {table_name!r}")

        capped = max(1, min(int(limit), 100))
        off = max(0, int(offset))
        pk = PK_MAP[table_name]
        order_col = f'"{pk}"' if session.db_backend == "postgres" else f"`{pk}`"
        sql = f"SELECT * FROM {self._q_tbl(session, table_name)} ORDER BY {order_col} LIMIT %s OFFSET %s"

        t0 = time.perf_counter()
        conn = self._open_conn(session, schema_only=False)
        try:
            with conn.cursor() as cur:
                cur.execute(sql, (capped + 1, off))
                cols = [d[0] for d in (cur.description or [])]
                fetched = cur.fetchmany(capped + 1)
                truncated = len(fetched) > capped
                rows = [tuple(r) for r in fetched[:capped]]
        finally:
            conn.close()

        active_bg = [
            c for c in cols if self._is_bg_active_safe(session.username, table_name, c)
        ]
        self._detect_and_audit_expired_access(session, [table_name])
        self._audit(
            session,
            event_type="SUPPORT_VIEW_BROWSED",
            severity="INFO",
            resource=table_name,
            outcome="SUCCESS",
            details={"row_count": len(rows), "active_break_glass_columns": active_bg},
        )
        return QueryResult(
            columns=cols,
            rows=rows,
            truncated=truncated,
            duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            active_break_glass_columns=active_bg,
        )

    # ── internal helpers ──────────────────────────────────────────────────────

    def _open_conn(self, session: AuthSession, *, schema_only: bool):
        if self._conn_provider is not None:
            return self._conn_provider(session, schema_only=schema_only)
        return open_role_connection(session, self._settings, read_only=True, schema_only=schema_only)

    def _q_tbl(self, session: AuthSession, tbl: str) -> str:
        if session.db_backend == "postgres":
            return f'"{session.db_schema}"."{tbl}"'
        return f"`{session.db_schema}`.`{tbl}`"

    def _load_catalog_entries(self, cat_file: Path) -> list[dict[str, Any]]:
        if cat_file.exists():
            return yaml.safe_load(cat_file.read_text(encoding="utf-8")) or []
        db_guess = "postgres" if "postgres" in cat_file.name else "mysql"
        return self._store.get_latest_scan_columns(db_guess)

    def _is_bg_active_safe(self, username: str, table: str, column: str) -> bool:
        try:
            return self._store.is_break_glass_active(
                username=username, table_name=table, column_name=column
            )
        except Exception:
            return False

    def _detect_and_audit_expired_access(self, session: AuthSession, tables: list[str]) -> None:
        """Audit if Support queries a table shortly after a grant expired/was revoked."""
        try:
            self._store.sync_expired_grants()
            grants = self._store.list_break_glass_grants(
                requesting_user=session.username, limit=50
            )
            now = utc_now()
            for g in grants:
                if g.table_name in tables and g.grant_status in ("EXPIRED", "REVOKED"):
                    age_sec = (now - (g.revoked_at or g.expires_at)).total_seconds()
                    if 0 <= age_sec <= 3600:
                        self._audit(
                            session,
                            event_type="BREAK_GLASS_EXPIRED_ATTEMPT",
                            severity="HIGH",
                            resource=f"{g.table_name}.{g.column_name}",
                            outcome="DENIED",
                            details={
                                "grant_id": g.grant_id,
                                "grant_status": g.grant_status,
                                "note": "Table queried after break-glass grant expired/revoked; view stayed masked.",
                            },
                        )
        except Exception as exc:
            logger.debug("Expired-grant check skipped: %s", exc)

    def _audit(
        self,
        session: AuthSession,
        *,
        event_type: str,
        severity: str,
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
                    database_id=session.db_backend,
                    resource=resource,
                    outcome=outcome,
                    details=details,
                )
            )
        except Exception as exc:
            logger.debug("Query audit skipped: %s", exc)
