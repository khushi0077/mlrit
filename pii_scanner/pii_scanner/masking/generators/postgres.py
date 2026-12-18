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

import csv
import logging
import re
from pathlib import Path
from typing import Any

from ..freetext_mask import SQL_MASKABLE_TYPES, build_pg_mask_expression
from .base import AbstractSQLGenerator, CatalogEntry

logger = logging.getLogger(__name__)

_PK_MAP: dict[str, str] = {
    "accounts":               "account_no",
    "branches":               "branch_code",
    "cards":                  "CARD_REF",
    "customers":              "customer_id",
    "international_customers":"customer_id",
    "kyc_records":            "kyc_id",
    "loan_applications":      "app_id",
    "support_tickets":        "ticket_id",
    "transactions":           "txn_id",
}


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
        p = (Path(__file__).parents[4]
             / "B1_Smart_Data_Masking_PII" / "data" / "users.csv")
        if not p.exists():
            logger.warning("users.csv not found at %s", p)
            return []
        with open(p, newline="", encoding="utf-8") as fh:
            return list(csv.DictReader(fh))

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
        return stmts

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
        for rc in self._policy._policy.get("roles", []):
            role = rc["db_role"]
            stmts.append(
                f"DO $$ BEGIN IF NOT EXISTS "
                f"(SELECT 1 FROM pg_roles WHERE rolname='{role}') "
                f"THEN CREATE ROLE {_q(role)} NOLOGIN; END IF; END $$"
            )
        pw = {
            "Admin":   s.get("role_admin_password",   "admin_demo_pass"),
            "Support": s.get("role_support_password", "support_demo_pass"),
            "Analyst": s.get("role_analyst_password", "analyst_demo_pass"),
        }
        rmap = {"Admin":"role_admin","Support":"role_support","Analyst":"role_analyst"}
        for user in self._users:
            uname = user["username"]
            rs = user["role"]
            db_role = rmap.get(rs)
            if db_role is None:
                continue
            stmts.append(
                f"DO $$ BEGIN IF NOT EXISTS "
                f"(SELECT 1 FROM pg_roles WHERE rolname='{uname}') "
                f"THEN CREATE USER {_q(uname)} WITH PASSWORD '{pw.get(rs,'x')}' "
                f"NOINHERIT; END IF; END $$"
            )
            stmts.append(f"GRANT {_q(db_role)} TO {_q(uname)}")
            stmts.append(
                f"ALTER ROLE {_q(uname)} SET search_path = "
                f"{_q('role_'+rs.lower())}, public"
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
            masked_expr = build_pg_mask_expression(col, maskable)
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
                return f"({fn(col)})"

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
        for user in self._users:
            stmts.append(f"DROP USER IF EXISTS {_q(user['username'])}")
        for rc in self._policy._policy.get("roles", []):
            schema, db_role = rc["db_schema"], rc["db_role"]
            for t in self._tables:
                stmts.append(f"DROP VIEW IF EXISTS {_q(schema)}.{_q(t)} CASCADE")
            stmts.append(f"DROP SCHEMA IF EXISTS {_q(schema)} CASCADE")
            stmts.append(f"DROP ROLE IF EXISTS {_q(db_role)}")
        # Triggers and trigger functions
        by_table: dict[str, bool] = {}
        for e in self._hash_targets:
            by_table.setdefault(e.table, True)
        for table in by_table:
            trig = f"trg_masking_tokens_{table.lower()}"
            stmts.append(f"DROP TRIGGER IF EXISTS {_q(trig)} ON public.{_q(table)}")
            stmts.append(
                f"DROP FUNCTION IF EXISTS _masking.trg_tokens_{table.lower()}() CASCADE"
            )
        # Fallback functions
        for entry in self._hash_targets:
            fb = f"public.tok_fb_{_tok_name(entry.table, entry.column)}"
            stmts.append(f"DROP FUNCTION IF EXISTS {fb}(text) CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.name_flags CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.tokens CASCADE")
        stmts.append("DROP FUNCTION IF EXISTS _masking.hmac_token(text) CASCADE")
        stmts.append("DROP FUNCTION IF EXISTS _masking.set_key(text) CASCADE")
        stmts.append("DROP TABLE IF EXISTS _masking.hmac_key CASCADE")
        stmts.append("DROP SCHEMA IF EXISTS _masking CASCADE")
        return stmts
