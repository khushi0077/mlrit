"""PostgreSQL masking SQL generator.

Execution order enforced by all_setup_statements():
  1. setup_key_store   – schema, tables (tokens, name_flags), functions,
                         set_key, fallback tok_fb_ functions.
                         Views reference tok_fb_ so it must exist first.
  2. setup_roles / setup_schemas / revoke_raw_access
  3. generate_views / grant_permissions  (uses tok_fb_ + name_flags)
  4. create_triggers   – AFTER INSERT OR UPDATE to keep tokens fresh
  5. populate_tokens   – bulk INSERT into _masking.tokens
     (name_flags populated separately by apply.py in Python)
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from ...config import get_role_password, load_user_roster
from ..freetext_mask import SQL_MASKABLE_TYPES, build_pg_mask_expression
from .base import AbstractSQLGenerator, CatalogEntry, PK_MAP

logger = logging.getLogger(__name__)

_PK_MAP: dict[str, str] = PK_MAP


def _q(n: str) -> str:
    return f'"{n}"'


def _tok_name(table: str, column: str) -> str:
    slug = re.sub(r"[^a-z0-9_]+", "_", f"{table}_{column}".lower())
    return f"tok_{slug}"


# ── partial helpers ────────────────────────────────────────────────────────

def _balance_range_pg(c: str) -> str:
    return (f"CASE WHEN {c}<100000 THEN '<1L' WHEN {c}<1000000 THEN '1-10L' "
            f"WHEN {c}<5000000 THEN '10-50L' ELSE '>50L' END")


def _partial_card_pg(c: str) -> str:
    return (f"CASE WHEN {c}~'^[\\d \\-]{{13,19}}$' THEN "
            f"regexp_replace({c},'(\\d{{4}})[\\d \\-]{{4,11}}(\\d{{4}})','\\1-XXXX-XXXX-\\2') "
            f"ELSE regexp_replace({c},'.','X','g') END")


def _partial_name_pg(c: str) -> str:
    return (f"array_to_string(ARRAY(SELECT left(w,1)||'***' "
            f"FROM unnest(string_to_array({c},' ')) AS w),' ')")


def _partial_phone_pg(c: str) -> str:
    return f"'+91-XXXXX-'||right(regexp_replace({c},'[^0-9]','','g'),4)"


def _partial_email_pg(c: str) -> str:
    return (f"CASE WHEN {c} LIKE '%@%' "
            f"THEN '****'||substring({c} FROM position('@' IN {c})) "
            f"ELSE regexp_replace({c},'.','*','g') END")


def _partial_pan_pg(c: str) -> str:
    return (f"CASE WHEN {c}~'^[A-Z]{{5}}[0-9]{{4}}[A-Z]$' "
            f"THEN left({c},5)||'XXXX'||right({c},1) "
            f"ELSE regexp_replace({c},'.','X','g') END")


def _partial_aadhaar_pg(c: str) -> str:
    return f"'XXXX-XXXX-'||right(regexp_replace({c},'[^0-9]','','g'),4)"


def _partial_ssn_pg(c: str) -> str:
    return f"'XXX-XX-'||right(regexp_replace({c},'[^0-9]','','g'),4)"


def _partial_dob_pg(c: str, dt: str) -> str:
    if "date" in dt.lower() or "timestamp" in dt.lower():
        return f"extract(year from {c})::text"
    return f"left({c}::text,4)"


def _partial_upi_pg(c: str) -> str:
    return (f"CASE WHEN {c} LIKE '%@%' "
            f"THEN 'XXXX'||substring({c} FROM position('@' IN {c})) "
            f"ELSE regexp_replace({c},'.','X','g') END")


_FMT = {
    "partial_card":    _partial_card_pg,
    "partial_name":    _partial_name_pg,
    "partial_phone":   _partial_phone_pg,
    "partial_email":   _partial_email_pg,
    "partial_pan":     _partial_pan_pg,
    "partial_aadhaar": _partial_aadhaar_pg,
    "partial_ssn":     _partial_ssn_pg,
    "partial_upi":     _partial_upi_pg,
}


class PostgresSQLGenerator(AbstractSQLGenerator):

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._users = self._load_users()
        self._hash_targets: list[CatalogEntry] = self._compute_hash_targets()

    def _load_users(self) -> list[dict[str, str]]:
        return load_user_roster()

    def _compute_hash_targets(self) -> list[CatalogEntry]:
        targets: list[CatalogEntry] = []
        for role in self._policy.role_names():
            if role == "Admin":
                continue
            for entry in self._catalog:
                if entry not in targets:
                    action = self._policy.resolve(
                        role, entry.tag, entry.pii_types, entry.content_kind)
                    if action.action == "HASH":
                        targets.append(entry)
        return targets

    # ── 1. Key store + fallback functions (must run BEFORE views) ────────────

    def setup_key_store(self) -> list[str]:
        sql_path = Path(__file__).parent.parent / "hash_fn" / "postgres.sql"
        stmts: list[str] = [sql_path.read_text(encoding="utf-8")]
        # Token-map table
        stmts.append(
            "CREATE TABLE IF NOT EXISTS _masking.tokens ("
            "tbl TEXT NOT NULL, col TEXT NOT NULL, pk TEXT NOT NULL, "
            "token TEXT NOT NULL, PRIMARY KEY (tbl, col, pk))"
        )
        stmts.append(
            "CREATE INDEX IF NOT EXISTS ix_tokens_lookup "
            "ON _masking.tokens (tbl, col, pk)"
        )
        stmts.append("REVOKE ALL ON _masking.tokens FROM PUBLIC")
        # Name-flag table
        stmts.append(
            "CREATE TABLE IF NOT EXISTS _masking.name_flags ("
            "tbl TEXT NOT NULL, pk TEXT NOT NULL, col TEXT NOT NULL, "
            "has_name BOOLEAN NOT NULL DEFAULT FALSE, "
            "PRIMARY KEY (tbl, pk, col))"
        )
        stmts.append(
            "CREATE INDEX IF NOT EXISTS ix_name_flags_lookup "
            "ON _masking.name_flags (tbl, col, pk)"
        )
        stmts.append("REVOKE ALL ON _masking.name_flags FROM PUBLIC")
        # Set the HMAC key so hmac_token() works for all subsequent calls
        stmts.append(f"SELECT _masking.set_key('{self._hmac_key}')")
        # Fallback functions: views reference these, so they must exist here
        # (before generate_views is called)
        stmts += self._fallback_functions()
        # Break-glass tables and SECURITY DEFINER enforcement functions
        stmts += self._setup_break_glass()
        return stmts

    def _setup_break_glass(self) -> list[str]:
        """Create DB-enforced break-glass request/grant tables and functions."""
        return [
            """
            CREATE TABLE IF NOT EXISTS _masking.break_glass_requests (
                request_id      TEXT PRIMARY KEY,
                requesting_user TEXT NOT NULL,
                database_id     TEXT NOT NULL,
                table_name      TEXT NOT NULL,
                column_name     TEXT NOT NULL,
                justification   TEXT NOT NULL CHECK (char_length(btrim(justification)) >= 10),
                status          TEXT NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED')),
                requested_at    TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
                decided_by      TEXT,
                decided_at      TIMESTAMPTZ,
                decision_note   TEXT,
                CONSTRAINT chk_bg_req_no_self CHECK (decided_by IS NULL OR decided_by <> requesting_user)
            )
            """,
            "REVOKE ALL ON _masking.break_glass_requests FROM PUBLIC",
            """
            CREATE TABLE IF NOT EXISTS _masking.break_glass_grants (
                grant_id        TEXT PRIMARY KEY,
                request_id      TEXT NOT NULL UNIQUE REFERENCES _masking.break_glass_requests(request_id),
                requesting_user TEXT NOT NULL,
                approving_admin TEXT NOT NULL,
                database_id     TEXT NOT NULL,
                table_name      TEXT NOT NULL,
                column_name     TEXT NOT NULL,
                justification   TEXT NOT NULL,
                created_at      TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
                expires_at      TIMESTAMPTZ NOT NULL,
                grant_status    TEXT NOT NULL CHECK (grant_status IN ('ACTIVE', 'EXPIRED', 'REVOKED')),
                revoked_by      TEXT,
                revoked_at      TIMESTAMPTZ,
                CONSTRAINT chk_bg_grant_no_self CHECK (approving_admin <> requesting_user),
                CONSTRAINT chk_bg_grant_window CHECK (expires_at > created_at)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS ix_bg_grants_active
            ON _masking.break_glass_grants (requesting_user, table_name, column_name, grant_status, expires_at)
            """,
            "REVOKE ALL ON _masking.break_glass_grants FROM PUBLIC",
            # Read-only STABLE view helper in public (security_barrier checks caller ACL;
            # derives identity strictly from session_user inside SECURITY DEFINER)
            """
            CREATE OR REPLACE FUNCTION public.bg_view_active(p_tbl TEXT, p_col TEXT)
            RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
                SELECT EXISTS (
                    SELECT 1 FROM _masking.break_glass_grants
                    WHERE requesting_user = session_user
                      AND table_name = p_tbl
                      AND column_name = p_col
                      AND grant_status = 'ACTIVE'
                      AND revoked_at IS NULL
                      AND expires_at > clock_timestamp()
                );
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_view_active(TEXT, TEXT) FROM PUBLIC",
            # Support request submission (identity + PENDING status enforced inside DB)
            """
            CREATE OR REPLACE FUNCTION public.bg_submit_request(
                p_req_id TEXT, p_db TEXT, p_tbl TEXT, p_col TEXT, p_just TEXT
            ) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            BEGIN
                IF NOT pg_has_role(session_user, 'role_support', 'MEMBER') THEN
                    RAISE EXCEPTION 'Only Support users may submit break-glass requests.';
                END IF;
                IF char_length(btrim(COALESCE(p_just, ''))) < 10 THEN
                    RAISE EXCEPTION 'Mandatory business justification must be at least 10 characters.';
                END IF;
                INSERT INTO _masking.break_glass_requests
                    (request_id, requesting_user, database_id, table_name, column_name,
                     justification, status, requested_at)
                VALUES
                    (p_req_id, session_user, p_db, p_tbl, p_col,
                     btrim(p_just), 'PENDING', clock_timestamp());
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_submit_request(TEXT,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC",
            # Admin approve / reject (enforces Admin role + approver != requester)
            """
            CREATE OR REPLACE FUNCTION public.bg_decide_request(
                p_req_id TEXT, p_approve BOOLEAN, p_dur_mins INTEGER,
                p_note TEXT, p_grant_id TEXT
            ) RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            DECLARE
                v_req RECORD;
                v_now TIMESTAMPTZ := clock_timestamp();
            BEGIN
                IF NOT pg_has_role(session_user, 'role_admin', 'MEMBER') THEN
                    RAISE EXCEPTION 'Only Admin users may decide break-glass requests.';
                END IF;
                SELECT * INTO v_req FROM _masking.break_glass_requests
                WHERE request_id = p_req_id FOR UPDATE;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Break-glass request not found: %', p_req_id;
                END IF;
                IF v_req.status <> 'PENDING' THEN
                    RAISE EXCEPTION 'Break-glass request % is already %', p_req_id, v_req.status;
                END IF;
                IF v_req.requesting_user = session_user THEN
                    RAISE EXCEPTION 'Self-approval of break-glass requests is prohibited.';
                END IF;
                UPDATE _masking.break_glass_requests
                SET status = CASE WHEN p_approve THEN 'APPROVED' ELSE 'REJECTED' END,
                    decided_by = session_user,
                    decided_at = v_now,
                    decision_note = NULLIF(btrim(COALESCE(p_note, '')), '')
                WHERE request_id = p_req_id;
                IF p_approve THEN
                    IF p_dur_mins IS NULL OR p_dur_mins < 1 OR p_dur_mins > 240 THEN
                        RAISE EXCEPTION 'Permitted break-glass duration must be between 1 and 240 minutes.';
                    END IF;
                    INSERT INTO _masking.break_glass_grants
                        (grant_id, request_id, requesting_user, approving_admin, database_id,
                         table_name, column_name, justification, created_at, expires_at, grant_status)
                    VALUES
                        (p_grant_id, v_req.request_id, v_req.requesting_user, session_user,
                         v_req.database_id, v_req.table_name, v_req.column_name,
                         v_req.justification, v_now,
                         v_now + make_interval(mins => p_dur_mins), 'ACTIVE');
                END IF;
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_decide_request(TEXT,BOOLEAN,INTEGER,TEXT,TEXT) FROM PUBLIC",
            # Admin immediate grant revocation
            """
            CREATE OR REPLACE FUNCTION public.bg_revoke_grant(p_grant_id TEXT)
            RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            BEGIN
                IF NOT pg_has_role(session_user, 'role_admin', 'MEMBER') THEN
                    RAISE EXCEPTION 'Only Admin users may revoke break-glass grants.';
                END IF;
                UPDATE _masking.break_glass_grants
                SET grant_status = 'REVOKED',
                    revoked_by = session_user,
                    revoked_at = clock_timestamp()
                WHERE grant_id = p_grant_id AND grant_status = 'ACTIVE';
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Active break-glass grant not found: %', p_grant_id;
                END IF;
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_revoke_grant(TEXT) FROM PUBLIC",
            # Sync expired grants
            """
            CREATE OR REPLACE FUNCTION public.bg_sync_expired_grants()
            RETURNS TABLE (
                grant_id TEXT, request_id TEXT, requesting_user TEXT, approving_admin TEXT,
                database_id TEXT, table_name TEXT, column_name TEXT, justification TEXT,
                created_at TIMESTAMPTZ, expires_at TIMESTAMPTZ, grant_status TEXT,
                revoked_by TEXT, revoked_at TIMESTAMPTZ
            ) LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            BEGIN
                RETURN QUERY
                UPDATE _masking.break_glass_grants g
                SET grant_status = 'EXPIRED'
                WHERE g.grant_status = 'ACTIVE' AND g.expires_at <= clock_timestamp()
                RETURNING g.grant_id, g.request_id, g.requesting_user, g.approving_admin,
                          g.database_id, g.table_name, g.column_name, g.justification,
                          g.created_at, g.expires_at, g.grant_status, g.revoked_by, g.revoked_at;
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_sync_expired_grants() FROM PUBLIC",
            # Scoped request reader
            """
            CREATE OR REPLACE FUNCTION public.bg_list_requests(
                p_user TEXT, p_status TEXT, p_limit INTEGER
            ) RETURNS TABLE (
                request_id TEXT, requesting_user TEXT, database_id TEXT, table_name TEXT,
                column_name TEXT, justification TEXT, status TEXT, requested_at TIMESTAMPTZ,
                decided_by TEXT, decided_at TIMESTAMPTZ, decision_note TEXT
            ) LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            DECLARE
                v_filter_user TEXT := p_user;
            BEGIN
                IF NOT (
                    pg_has_role(session_user, 'role_admin', 'MEMBER')
                    OR pg_has_role(session_user, 'role_auditor', 'MEMBER')
                ) THEN
                    v_filter_user := session_user;
                END IF;
                RETURN QUERY
                SELECT r.request_id, r.requesting_user, r.database_id, r.table_name,
                       r.column_name, r.justification, r.status, r.requested_at,
                       r.decided_by, r.decided_at, r.decision_note
                FROM _masking.break_glass_requests r
                WHERE (v_filter_user IS NULL OR r.requesting_user = v_filter_user)
                  AND (p_status IS NULL OR r.status = p_status)
                ORDER BY r.requested_at DESC
                LIMIT GREATEST(1, COALESCE(p_limit, 100));
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_list_requests(TEXT,TEXT,INTEGER) FROM PUBLIC",
            # Scoped grant reader
            """
            CREATE OR REPLACE FUNCTION public.bg_list_grants(
                p_user TEXT, p_status TEXT, p_limit INTEGER
            ) RETURNS TABLE (
                grant_id TEXT, request_id TEXT, requesting_user TEXT, approving_admin TEXT,
                database_id TEXT, table_name TEXT, column_name TEXT, justification TEXT,
                created_at TIMESTAMPTZ, expires_at TIMESTAMPTZ, grant_status TEXT,
                revoked_by TEXT, revoked_at TIMESTAMPTZ
            ) LANGUAGE plpgsql SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            DECLARE
                v_filter_user TEXT := p_user;
            BEGIN
                UPDATE _masking.break_glass_grants g
                SET grant_status = 'EXPIRED'
                WHERE g.grant_status = 'ACTIVE' AND g.expires_at <= clock_timestamp();

                IF NOT (
                    pg_has_role(session_user, 'role_admin', 'MEMBER')
                    OR pg_has_role(session_user, 'role_auditor', 'MEMBER')
                ) THEN
                    v_filter_user := session_user;
                END IF;
                RETURN QUERY
                SELECT g.grant_id, g.request_id, g.requesting_user, g.approving_admin,
                       g.database_id, g.table_name, g.column_name, g.justification,
                       g.created_at, g.expires_at, g.grant_status, g.revoked_by, g.revoked_at
                FROM _masking.break_glass_grants g
                WHERE (v_filter_user IS NULL OR g.requesting_user = v_filter_user)
                  AND (p_status IS NULL OR g.grant_status = p_status)
                ORDER BY g.created_at DESC
                LIMIT GREATEST(1, COALESCE(p_limit, 100));
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_list_grants(TEXT,TEXT,INTEGER) FROM PUBLIC",
            # Active check helper for CLI UI
            """
            CREATE OR REPLACE FUNCTION public.bg_is_active_for(
                p_user TEXT, p_tbl TEXT, p_col TEXT
            ) RETURNS BOOLEAN LANGUAGE plpgsql STABLE SECURITY DEFINER
            SET search_path = _masking, pg_catalog AS $$
            DECLARE
                v_user TEXT := p_user;
            BEGIN
                IF NOT (
                    pg_has_role(session_user, 'role_admin', 'MEMBER')
                    OR pg_has_role(session_user, 'role_auditor', 'MEMBER')
                ) THEN
                    v_user := session_user;
                END IF;
                RETURN EXISTS (
                    SELECT 1 FROM _masking.break_glass_grants
                    WHERE requesting_user = v_user
                      AND table_name = p_tbl
                      AND column_name = p_col
                      AND grant_status = 'ACTIVE'
                      AND revoked_at IS NULL
                      AND expires_at > clock_timestamp()
                );
            END;
            $$
            """,
            "REVOKE ALL ON FUNCTION public.bg_is_active_for(TEXT,TEXT,TEXT) FROM PUBLIC",
        ]

    def _fallback_functions(self) -> list[str]:
        """Per-column SECURITY DEFINER fallback for rows missing from token-map.

        Called at view-creation time for rows inserted after apply ran (the
        trigger will normally have added them, but the fallback ensures the
        view still works even if the trigger fires late).
        """
        stmts: list[str] = []
        for entry in self._hash_targets:
            pk = _PK_MAP.get(entry.table)
            if pk is None:
                continue
            fn = f"public.tok_fb_{_tok_name(entry.table, entry.column)}"
            stmts.append(
                f"CREATE OR REPLACE FUNCTION {fn}(p_pk text)\n"
                f"RETURNS text LANGUAGE sql\n"
                f"SECURITY DEFINER SET search_path = _masking, public, pg_catalog\n"
                f"AS $$\n"
                f"SELECT _masking.hmac_token({_q(entry.column)}::text)\n"
                f"FROM public.{_q(entry.table)}\n"
                f"WHERE {_q(pk)}::text = p_pk\n"
                f"$$"
            )
            stmts.append(f"REVOKE ALL ON FUNCTION {fn}(text) FROM PUBLIC")
        return stmts

    # ── 2. Roles and users ────────────────────────────────────────────────────

    def setup_roles(self) -> list[str]:
        stmts: list[str] = []
        s = self._settings
        roles = self._policy._policy.get("roles", [])
        role_cfg_by_name = {rc["name"]: rc for rc in roles}
        for rc in roles:
            role = rc["db_role"]
            stmts.append(
                f"DO $$ BEGIN IF NOT EXISTS "
                f"(SELECT 1 FROM pg_roles WHERE rolname='{role}') "
                f"THEN CREATE ROLE {_q(role)} NOLOGIN; END IF; END $$"
            )
        for user in self._users:
            uname = user["username"]
            rs = user["role"]
            rc = role_cfg_by_name.get(rs)
            if rc is None:
                continue
            db_role = rc["db_role"]
            db_schema = rc["db_schema"]
            pw = get_role_password(s, rs).replace("'", "''")
            stmts.append(
                f"DO $$ BEGIN IF NOT EXISTS "
                f"(SELECT 1 FROM pg_roles WHERE rolname='{uname}') "
                f"THEN CREATE USER {_q(uname)} WITH PASSWORD '{pw}' "
                f"NOINHERIT; END IF; END $$"
            )
            stmts.append(f"GRANT {_q(db_role)} TO {_q(uname)}")
            stmts.append(
                f"ALTER ROLE {_q(uname)} SET search_path = "
                f"{_q(db_schema)}, public"
            )
        return stmts

    # ── 3. Schemas ────────────────────────────────────────────────────────────

    def setup_schemas(self) -> list[str]:
        stmts: list[str] = []
        for rc in self._policy._policy.get("roles", []):
            schema = rc["db_schema"]
            db_role = rc["db_role"]
            stmts.append(
                f"CREATE SCHEMA IF NOT EXISTS {_q(schema)} "
                f"AUTHORIZATION {_q(db_role)}"
            )
            stmts.append(f"REVOKE ALL ON SCHEMA {_q(schema)} FROM PUBLIC")
            stmts.append(f"GRANT USAGE ON SCHEMA {_q(schema)} TO {_q(db_role)}")
        return stmts

    # ── 4. Views ──────────────────────────────────────────────────────────────

    def generate_views(self, role: str) -> list[str]:
        schema = self._policy.role_config(role)["db_schema"]
        stmts: list[str] = []
        for table, entries in self._tables.items():
            cols = ",\n".join(
                f"  {self._col_expr(role, e)} AS {_q(e.column)}"
                for e in sorted(entries, key=lambda e: e.column)
            )
            stmts.append(
                f"CREATE OR REPLACE VIEW {_q(schema)}.{_q(table)}\n"
                f"WITH (security_barrier=true) AS\n"
                f"SELECT\n{cols}\nFROM public.{_q(table)}"
            )
        return stmts

    def _col_expr(self, role: str, entry: CatalogEntry) -> str:
        expr = self._base_col_expr(role, entry)
        if role == "Support":
            action = self._policy.resolve(
                role, entry.tag, entry.pii_types, entry.content_kind
            )
            if action.action != "REVEAL":
                col = _q(entry.column)
                return (
                    f"CASE WHEN (SELECT public.bg_view_active('{entry.table}','{entry.column}')) "
                    f"THEN ({col})::text ELSE ({expr})::text END"
                )
        return expr

    def _base_col_expr(self, role: str, entry: CatalogEntry) -> str:
        col = _q(entry.column)
        cast = "text"
        action = self._policy.resolve(
            role, entry.tag, entry.pii_types, entry.content_kind)

        if action.action == "REVEAL":
            return col

        if action.action in ("REDACT_ALL", "REDACT"):
            return f"{action.redact_as}::{cast}"

        if action.action == "HASH":
            pk = _PK_MAP.get(entry.table)
            if pk is None:
                return f"'[REDACTED]'::{cast}"
            fb = f"public.tok_fb_{_tok_name(entry.table, entry.column)}"
            return (
                f"COALESCE("
                f"(SELECT tk.token FROM _masking.tokens tk "
                f"WHERE tk.tbl='{entry.table}' AND tk.col='{entry.column}' "
                f"AND tk.pk={_q(pk)}::text LIMIT 1),"
                f"{fb}({_q(pk)}::text))"
            )

        if action.action == "MASK_IN_PLACE":
            maskable = [t for t in entry.pii_types if t in SQL_MASKABLE_TYPES]
            # For free-text columns: always include UPI_ID in the chain when
            # EMAIL is present (they share the @ pattern; the scanner may have
            # missed UPI IDs that happen to use the same format as email).
            if "EMAIL" in maskable and "UPI_ID" not in maskable:
                maskable = maskable + ["UPI_ID"]
            pk = _PK_MAP.get(entry.table)
            if not maskable:
                return f"'[CONTENT REDACTED]'::{cast}"
            masked_expr = build_pg_mask_expression(f"({col})::text", maskable)
            if "PERSON_NAME" in entry.pii_types and pk is not None:
                # Redact when flag=TRUE or missing (safe default for new rows)
                return (
                    f"CASE WHEN EXISTS("
                    f"SELECT 1 FROM _masking.name_flags "
                    f"WHERE tbl='{entry.table}' AND col='{entry.column}' "
                    f"AND pk={_q(pk)}::text AND has_name=FALSE"
                    f") THEN ({masked_expr})::{cast} "
                    f"ELSE '[CONTENT REDACTED]'::{cast} END"
                )
            return f"({masked_expr})::{cast}"

        if action.action == "PARTIAL" and action.format:
            fmt = action.format
            if fmt == "partial_dob":
                return f"({_partial_dob_pg(col, entry.data_type)})"
            if fmt == "balance_range":
                return f"({_balance_range_pg(col)})"
            fn = _FMT.get(fmt)
            if fn:
                return f"({fn(f'({col})::text')})"

        return f"'[REDACTED]'::{cast}"

    # ── 5. Grants ─────────────────────────────────────────────────────────────

    def _principals(self, role: str) -> list[str]:
        rc = self._policy.role_config(role)
        return [rc["db_role"]] + [u["username"] for u in self._users
                                   if u["role"] == role]

    def grant_permissions(self, role: str) -> list[str]:
        schema = self._policy.role_config(role)["db_schema"]
        stmts: list[str] = []
        for p in self._principals(role):
            stmts.append(f"GRANT USAGE ON SCHEMA {_q(schema)} TO {_q(p)}")
            for t in self._tables:
                stmts.append(f"GRANT SELECT ON {_q(schema)}.{_q(t)} TO {_q(p)}")
            if role == "Admin":
                stmts.append(f"GRANT USAGE ON SCHEMA public TO {_q(p)}")
                for t in self._tables:
                    stmts.append(f"GRANT SELECT ON public.{_q(t)} TO {_q(p)}")
            if role != "Admin":
                # Grant EXECUTE on tok_fb_ fallback functions:
                # security_barrier views run as the caller, not the owner,
                # so the caller needs EXECUTE on any function called in the view.
                for entry in self._hash_targets:
                    fb = f"public.tok_fb_{_tok_name(entry.table, entry.column)}"
                    stmts.append(f"GRANT EXECUTE ON FUNCTION {fb}(text) TO {_q(p)}")
            if role == "Support":
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_view_active(TEXT,TEXT) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_submit_request(TEXT,TEXT,TEXT,TEXT,TEXT) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_list_requests(TEXT,TEXT,INTEGER) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_list_grants(TEXT,TEXT,INTEGER) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_sync_expired_grants() TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_is_active_for(TEXT,TEXT,TEXT) TO {_q(p)}"
                )
            elif role == "Admin":
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_decide_request(TEXT,BOOLEAN,INTEGER,TEXT,TEXT) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_revoke_grant(TEXT) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_list_requests(TEXT,TEXT,INTEGER) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_list_grants(TEXT,TEXT,INTEGER) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_sync_expired_grants() TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_is_active_for(TEXT,TEXT,TEXT) TO {_q(p)}"
                )
            elif role == "Auditor":
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_list_requests(TEXT,TEXT,INTEGER) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_list_grants(TEXT,TEXT,INTEGER) TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_sync_expired_grants() TO {_q(p)}"
                )
                stmts.append(
                    f"GRANT EXECUTE ON FUNCTION public.bg_is_active_for(TEXT,TEXT,TEXT) TO {_q(p)}"
                )
        return stmts

    def revoke_raw_access(self) -> list[str]:
        stmts: list[str] = []
        for t in self._tables:
            stmts.append(f"REVOKE ALL ON public.{_q(t)} FROM PUBLIC")
        stmts.append("REVOKE ALL ON SCHEMA _masking FROM PUBLIC")
        for rc in self._policy._policy.get("roles", []):
            if rc["name"] == "Admin":
                continue
            dr = rc["db_role"]
            for t in self._tables:
                stmts.append(f"REVOKE ALL ON public.{_q(t)} FROM {_q(dr)}")
            stmts.append(f"REVOKE ALL ON SCHEMA _masking FROM {_q(dr)}")
        return stmts

    # ── 6. Triggers ───────────────────────────────────────────────────────────

    def create_triggers(self) -> list[str]:
        """AFTER INSERT OR UPDATE: refresh token-map for the changed row.

        Does NOT touch base-table data, so raw checksums are unaffected.
        """
        stmts: list[str] = []
        by_table: dict[str, list[CatalogEntry]] = {}
        for e in self._hash_targets:
            by_table.setdefault(e.table, []).append(e)

        for table, entries in by_table.items():
            pk = _PK_MAP.get(table)
            if pk is None:
                continue
            fn_name = f"_masking.trg_tokens_{table.lower()}"
            upserts = "\n    ".join(
                f"IF NEW.{_q(e.column)} IS NOT NULL THEN\n"
                f"        INSERT INTO _masking.tokens (tbl,col,pk,token) "
                f"VALUES('{table}','{e.column}',NEW.{_q(pk)}::text,"
                f"_masking.hmac_token(NEW.{_q(e.column)}::text)) "
                f"ON CONFLICT (tbl,col,pk) DO UPDATE SET token=EXCLUDED.token;\n"
                f"    END IF;"
                for e in entries
            )
            stmts.append(
                f"CREATE OR REPLACE FUNCTION {fn_name}()\n"
                f"RETURNS trigger LANGUAGE plpgsql\n"
                f"SECURITY DEFINER SET search_path=_masking,public,pg_catalog\n"
                f"AS $$\nBEGIN\n    {upserts}\n    RETURN NEW;\nEND;\n$$"
            )
            stmts.append(f"REVOKE ALL ON FUNCTION {fn_name}() FROM PUBLIC")
            trig = f"trg_masking_tokens_{table.lower()}"
            stmts.append(
                f"DROP TRIGGER IF EXISTS {_q(trig)} ON public.{_q(table)}"
            )
            stmts.append(
                f"CREATE TRIGGER {_q(trig)}\n"
                f"AFTER INSERT OR UPDATE ON public.{_q(table)}\n"
                f"FOR EACH ROW EXECUTE FUNCTION {fn_name}()"
            )
        return stmts

    # ── 7. Token population (runs last) ───────────────────────────────────────

    def populate_tokens(self) -> list[str]:
        """Bulk-fill _masking.tokens.  name_flags is populated by apply.py."""
        stmts: list[str] = []
        for entry in self._hash_targets:
            pk = _PK_MAP.get(entry.table)
            if pk is None:
                continue
            stmts.append(
                f"DELETE FROM _masking.tokens "
                f"WHERE tbl='{entry.table}' AND col='{entry.column}'"
            )
            stmts.append(
                f"INSERT INTO _masking.tokens (tbl,col,pk,token)\n"
                f"SELECT '{entry.table}','{entry.column}',"
                f"{_q(pk)}::text,_masking.hmac_token({_q(entry.column)}::text)\n"
                f"FROM public.{_q(entry.table)}\n"
                f"WHERE {_q(entry.column)} IS NOT NULL"
            )
        return stmts

    # ── 8. Teardown ───────────────────────────────────────────────────────────

    def teardown(self) -> list[str]:
        stmts: list[str] = []
        # 1. Drop role views & schemas first
        for rc in self._policy._policy.get("roles", []):
            schema = rc["db_schema"]
            for t in self._tables:
                stmts.append(f"DROP VIEW IF EXISTS {_q(schema)}.{_q(t)} CASCADE")
            stmts.append(f"DROP SCHEMA IF EXISTS {_q(schema)} CASCADE")
        # 2. Triggers and trigger functions
        by_table: dict[str, bool] = {}
        for e in self._hash_targets:
            by_table.setdefault(e.table, True)
        for table in by_table:
            trig = f"trg_masking_tokens_{table.lower()}"
            stmts.append(f"DROP TRIGGER IF EXISTS {_q(trig)} ON public.{_q(table)}")
            stmts.append(
                f"DROP FUNCTION IF EXISTS _masking.trg_tokens_{table.lower()}() CASCADE"
            )
        # 3. Fallback & break-glass functions
        for entry in self._hash_targets:
            fb = f"public.tok_fb_{_tok_name(entry.table, entry.column)}"
            stmts.append(f"DROP FUNCTION IF EXISTS {fb}(text) CASCADE")
        for fn_sig in (
            "public.bg_submit_request(TEXT,TEXT,TEXT,TEXT,TEXT)",
            "public.bg_decide_request(TEXT,BOOLEAN,INTEGER,TEXT,TEXT)",
            "public.bg_revoke_grant(TEXT)",
            "public.bg_sync_expired_grants()",
            "public.bg_list_requests(TEXT,TEXT,INTEGER)",
            "public.bg_list_grants(TEXT,TEXT,INTEGER)",
            "public.bg_is_active_for(TEXT,TEXT,TEXT)",
            "public.bg_view_active(TEXT,TEXT)",
            "_masking.is_break_glass_active(TEXT,TEXT)",
        ):
            stmts.append(f"DROP FUNCTION IF EXISTS {fn_sig} CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.break_glass_grants CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.break_glass_requests CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.name_flags CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.tokens CASCADE")
        stmts.append("DROP FUNCTION IF EXISTS _masking.hmac_token(text) CASCADE")
        stmts.append("DROP FUNCTION IF EXISTS _masking.set_key(text) CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.hmac_key CASCADE")
        stmts.append("DROP SCHEMA IF EXISTS _masking CASCADE")
        # 4. Revoke remaining public / _saffron_sec grants before dropping roles/users
        principals = [rc["db_role"] for rc in self._policy._policy.get("roles", [])] + [
            u["username"] for u in self._users
        ]
        for p in principals:
            stmts.append(
                f"DO $$ BEGIN "
                f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='{p}') THEN "
                f"REVOKE ALL ON SCHEMA public FROM {_q(p)}; "
                f"REVOKE ALL ON ALL TABLES IN SCHEMA public FROM {_q(p)}; "
                f"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM {_q(p)}; "
                f"IF EXISTS (SELECT 1 FROM information_schema.schemata WHERE schema_name='_saffron_sec') THEN "
                f"REVOKE ALL ON ALL TABLES IN SCHEMA _saffron_sec FROM {_q(p)}; "
                f"REVOKE ALL ON SCHEMA _saffron_sec FROM {_q(p)}; "
                f"END IF; "
                f"END IF; END $$"
            )
        # 5. Drop users & roles last
        for user in self._users:
            stmts.append(f"DROP USER IF EXISTS {_q(user['username'])}")
        for rc in self._policy._policy.get("roles", []):
            stmts.append(f"DROP ROLE IF EXISTS {_q(rc['db_role'])}")
        return stmts
