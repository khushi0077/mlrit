"""MySQL masking SQL generator."""

from __future__ import annotations

import csv
import logging
from pathlib import Path
from typing import Any

from ..freetext_mask import (
    SQL_MASKABLE_TYPES,
    build_mysql_mask_expression,
)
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


def _bq(name: str) -> str:
    return f"`{name}`"


def _balance_range_mysql(col_ref: str) -> str:
    return (
        f"CASE "
        f"WHEN {col_ref} < 100000  THEN '<1L' "
        f"WHEN {col_ref} < 1000000 THEN '1-10L' "
        f"WHEN {col_ref} < 5000000 THEN '10-50L' "
        f"ELSE '>50L' END"
    )


def _partial_card_mysql(col_ref: str) -> str:
    return (
        f"CASE WHEN {col_ref} REGEXP '^[0-9 \\\\-]{{13,19}}$' "
        f"THEN CONCAT(LEFT(REGEXP_REPLACE({col_ref},'[^0-9]',''),4),'-XXXX-XXXX-',"
        f"RIGHT(REGEXP_REPLACE({col_ref},'[^0-9]',''),4)) "
        f"ELSE REGEXP_REPLACE({col_ref},'.','X') END"
    )


def _partial_name_mysql(col_ref: str) -> str:
    return f"CONCAT(LEFT({col_ref},1),'***')"


def _partial_phone_mysql(col_ref: str) -> str:
    return (
        f"CONCAT('+91-XXXXX-',RIGHT(REGEXP_REPLACE({col_ref},'[^0-9]',''),4))"
    )


def _partial_email_mysql(col_ref: str) -> str:
    return (
        f"CASE WHEN {col_ref} LIKE '%@%' "
        f"THEN CONCAT('****',SUBSTRING({col_ref},LOCATE('@',{col_ref}))) "
        f"ELSE REGEXP_REPLACE({col_ref},'.','*') END"
    )


def _partial_pan_mysql(col_ref: str) -> str:
    return (
        f"CASE WHEN {col_ref} REGEXP '^[A-Z]{{5}}[0-9]{{4}}[A-Z]$' "
        f"THEN CONCAT(LEFT({col_ref},5),'XXXX',RIGHT({col_ref},1)) "
        f"ELSE REGEXP_REPLACE({col_ref},'.','X') END"
    )


def _partial_aadhaar_mysql(col_ref: str) -> str:
    return (
        f"CONCAT('XXXX-XXXX-',RIGHT(REGEXP_REPLACE({col_ref},'[^0-9]',''),4))"
    )


def _partial_ssn_mysql(col_ref: str) -> str:
    return (
        f"CONCAT('XXX-XX-',RIGHT(REGEXP_REPLACE({col_ref},'[^0-9]',''),4))"
    )


def _partial_dob_mysql(col_ref: str, data_type: str) -> str:
    if data_type.lower() in ("date", "datetime", "timestamp"):
        return f"CAST(YEAR({col_ref}) AS CHAR)"
    return f"LEFT(CAST({col_ref} AS CHAR),4)"


def _partial_upi_mysql(col_ref: str) -> str:
    return (
        f"CASE WHEN {col_ref} LIKE '%@%' "
        f"THEN CONCAT('XXXX',SUBSTRING({col_ref},LOCATE('@',{col_ref}))) "
        f"ELSE REGEXP_REPLACE({col_ref},'.','X') END"
    )


_FORMAT_DISPATCH_MYSQL = {
    "partial_card":    _partial_card_mysql,
    "partial_name":    _partial_name_mysql,
    "partial_phone":   _partial_phone_mysql,
    "partial_email":   _partial_email_mysql,
    "partial_pan":     _partial_pan_mysql,
    "partial_aadhaar": _partial_aadhaar_mysql,
    "partial_ssn":     _partial_ssn_mysql,
    "partial_upi":     _partial_upi_mysql,
}


class MySQLSQLGenerator(AbstractSQLGenerator):
    """Generates all masking DDL for MySQL."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._users = self._load_users()

    def _load_users(self) -> list[dict[str, str]]:
        users_path = (
            Path(__file__).parent.parent.parent.parent.parent
            / "B1_Smart_Data_Masking_PII" / "data" / "users.csv"
        )
        if not users_path.exists():
            return []
        with open(users_path, newline="", encoding="utf-8") as fh:
            return list(csv.DictReader(fh))

    # ── Key store: pre-computed ipad/opad, two-call hmac_token ───────────────

    @staticmethod
    def _compute_key_blocks(key_hex: str) -> tuple[str, str]:
        """Return (ipad_hex, opad_hex) — 128-char hex each.

        Identical to what Python hmac uses, so tokens match across all three
        databases.  Called once during apply; the results are stored in the
        hmac_key table so hmac_token makes exactly two SHA2 calls.
        """
        import hashlib
        key = bytes.fromhex(key_hex)
        if len(key) > 64:
            key = hashlib.sha256(key).digest()
        key = key.ljust(64, b"\x00")
        ipad = bytes(b ^ 0x36 for b in key).hex()
        opad = bytes(b ^ 0x5c for b in key).hex()
        return ipad, opad

    def setup_key_store(self) -> list[str]:
        ipad, opad = self._compute_key_blocks(self._hmac_key)
        stmts: list[str] = []
        stmts.append(
            "CREATE DATABASE IF NOT EXISTS saffron_masking "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"
        )
        stmts.append(
            "CREATE TABLE IF NOT EXISTS saffron_masking.hmac_key ("
            "id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY, "
            "created TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
            "key_hex  VARCHAR(128) NOT NULL, "
            "ipad_hex CHAR(128)    NOT NULL DEFAULT '', "
            "opad_hex CHAR(128)    NOT NULL DEFAULT ''"
            ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        )
        # Two-call HMAC: pre-computed ipad/opad means no WHILE loop in SQL.
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.hmac_token")
        stmts.append(
            "CREATE FUNCTION saffron_masking.hmac_token(p_value TEXT) "
            "RETURNS CHAR(64) DETERMINISTIC SQL SECURITY DEFINER BEGIN "
            "DECLARE v_ipad  CHAR(128); "
            "DECLARE v_opad  CHAR(128); "
            "DECLARE v_norm  TEXT; "
            "DECLARE v_inner CHAR(64); "
            "IF p_value IS NULL THEN RETURN NULL; END IF; "
            "SELECT ipad_hex, opad_hex INTO v_ipad, v_opad "
            "  FROM saffron_masking.hmac_key ORDER BY id DESC LIMIT 1; "
            "IF v_ipad IS NULL OR v_ipad = '' THEN "
            "  SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = "
            "  'saffron_masking: HMAC key not set. Run apply first.'; "
            "END IF; "
            "SET v_norm  = LOWER(REGEXP_REPLACE(p_value, '[[:space:]\\\\-]+', '')); "
            "SET v_inner = SHA2(UNHEX(CONCAT(v_ipad, HEX(v_norm))), 256); "
            "RETURN LOWER(SHA2(UNHEX(CONCAT(v_opad, v_inner)), 256)); "
            "END"
        )
        stmts.append("DELETE FROM saffron_masking.hmac_key")
        stmts.append(
            f"INSERT INTO saffron_masking.hmac_key (key_hex, ipad_hex, opad_hex) "
            f"VALUES ('{self._hmac_key}', '{ipad}', '{opad}')"
        )
        # Name-flag table: must exist before views reference it
        stmts.append(
            "CREATE TABLE IF NOT EXISTS saffron_masking.name_flags ("
            "tbl VARCHAR(64) NOT NULL, pk VARCHAR(64) NOT NULL, "
            "col VARCHAR(64) NOT NULL, has_name TINYINT(1) NOT NULL DEFAULT 0, "
            "PRIMARY KEY (tbl, pk, col)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        )
        return stmts

    # ── Roles and users ──────────────────────────────────────────────────────

    def setup_roles(self) -> list[str]:
        stmts: list[str] = []
        s = self._settings
        for role_cfg in self._policy._policy.get("roles", []):
            stmts.append(f"CREATE ROLE IF NOT EXISTS {_bq(role_cfg['db_role'])}")
        pw_map = {
            "Admin":   s.get("role_admin_password", "admin_demo_pass"),
            "Support": s.get("role_support_password", "support_demo_pass"),
            "Analyst": s.get("role_analyst_password", "analyst_demo_pass"),
        }
        role_name_map = {
            "Admin":   "role_admin",
            "Support": "role_support",
            "Analyst": "role_analyst",
        }
        for user in self._users:
            uname = user["username"]
            role_str = user["role"]
            db_role = role_name_map.get(role_str)
            pw = pw_map.get(role_str, "demo_pass")
            if db_role is None:
                continue
            stmts.append(
                f"CREATE USER IF NOT EXISTS '{uname}'@'%' IDENTIFIED BY '{pw}'"
            )
            stmts.append(f"GRANT {_bq(db_role)} TO '{uname}'@'%'")
            stmts.append(f"ALTER USER '{uname}'@'%' DEFAULT ROLE {_bq(db_role)}")
        return stmts

    # ── Schemas (databases) ──────────────────────────────────────────────────

    def setup_schemas(self) -> list[str]:
        stmts: list[str] = []
        for role_cfg in self._policy._policy.get("roles", []):
            stmts.append(
                f"CREATE DATABASE IF NOT EXISTS {_bq(role_cfg['db_schema'])} "
                f"CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci"
            )
        return stmts

    # ── Views ────────────────────────────────────────────────────────────────

    def generate_views(self, role: str) -> list[str]:
        role_cfg = self._policy.role_config(role)
        schema = role_cfg["db_schema"]
        stmts: list[str] = []
        for table, entries in self._tables.items():
            col_exprs = []
            for entry in sorted(entries, key=lambda e: e.column):
                col_exprs.append(
                    f"  {self._col_expr_mysql(role, entry)} AS {_bq(entry.column)}"
                )
            cols_sql = ",\n".join(col_exprs)
            stmts.append(
                f"CREATE OR REPLACE "
                f"DEFINER = CURRENT_USER "
                f"SQL SECURITY DEFINER "
                f"VIEW {_bq(schema)}.{_bq(table)} AS\n"
                f"SELECT\n{cols_sql}\n"
                f"FROM saffron_bank.{_bq(table)}"
            )
        return stmts

    def _col_expr_mysql(self, role: str, entry: CatalogEntry) -> str:
        col = _bq(entry.column)
        action = self._policy.resolve(
            role, entry.tag, entry.pii_types, entry.content_kind
        )
        if action.action == "REVEAL":
            return col
        if action.action in ("REDACT_ALL", "REDACT"):
            return action.redact_as
        if action.action == "HASH":
            # Views run as DEFINER, so restricted users never need EXECUTE on
            # the hash function; a direct call is both safe and fast (no
            # per-row correlated subquery).
            return f"saffron_masking.hmac_token({col})"
        if action.action == "MASK_IN_PLACE":
            maskable = [t for t in entry.pii_types if t in SQL_MASKABLE_TYPES]
            if "EMAIL" in maskable and "UPI_ID" not in maskable:
                maskable = maskable + ["UPI_ID"]
            has_name_type = "PERSON_NAME" in entry.pii_types
            pk = _PK_MAP.get(entry.table)
            if not maskable:
                return "'[CONTENT REDACTED]'"
            masked_expr = build_mysql_mask_expression(col, maskable)
            if has_name_type and pk is not None:
                # Redact when name flag is true or missing (safe default).
                return (
                    f"CASE\n"
                    f"  WHEN (\n"
                    f"    SELECT has_name FROM saffron_masking.name_flags\n"
                    f"    WHERE tbl = '{entry.table}'\n"
                    f"      AND col = '{entry.column}'\n"
                    f"      AND pk = {_bq(pk)}\n"
                    f"  ) = FALSE THEN ({masked_expr})\n"
                    f"  ELSE '[CONTENT REDACTED]'\n"
                    f"END"
                )
            return masked_expr
        if action.action == "PARTIAL" and action.format:
            fmt = action.format
            if fmt == "partial_dob":
                return f"({_partial_dob_mysql(col, entry.data_type)})"
            if fmt == "balance_range":
                return f"({_balance_range_mysql(col)})"
            fn = _FORMAT_DISPATCH_MYSQL.get(fmt)
            if fn:
                return f"({fn(col)})"
        return "'[REDACTED]'"

    # ── Grants ───────────────────────────────────────────────────────────────

    def grant_permissions(self, role: str) -> list[str]:
        role_cfg = self._policy.role_config(role)
        schema = role_cfg["db_schema"]
        db_role = role_cfg["db_role"]
        stmts: list[str] = []
        stmts.append(f"GRANT SELECT ON {_bq(schema)}.* TO {_bq(db_role)}")
        for user in self._users:
            if user["role"] == role:
                stmts.append(
                    f"GRANT SELECT ON {_bq(schema)}.* TO '{user['username']}'@'%'"
                )
        if role == "Admin":
            stmts.append(f"GRANT SELECT ON saffron_bank.* TO {_bq(db_role)}")
            for user in self._users:
                if user["role"] == role:
                    stmts.append(
                        f"GRANT SELECT ON saffron_bank.* TO "
                        f"'{user['username']}'@'%'"
                    )
        # Deliberately NO EXECUTE grant on saffron_masking.hmac_token for
        # restricted roles or users: granting it would let them hash chosen
        # values and compare tokens.
        return stmts

    def revoke_raw_access(self) -> list[str]:
        stmts: list[str] = []
        for role_cfg in self._policy._policy.get("roles", []):
            if role_cfg["name"] == "Admin":
                continue
            db_role = role_cfg["db_role"]
            stmts.append(
                f"REVOKE ALL ON saffron_bank.* FROM {_bq(db_role)}"
            )
            stmts.append(
                f"REVOKE ALL ON saffron_masking.* FROM {_bq(db_role)}"
            )
        return stmts

    # ── Teardown ─────────────────────────────────────────────────────────────

    def teardown(self) -> list[str]:
        stmts: list[str] = []
        for user in self._users:
            stmts.append(f"DROP USER IF EXISTS '{user['username']}'@'%'")
        for role_cfg in self._policy._policy.get("roles", []):
            stmts.append(f"DROP DATABASE IF EXISTS {_bq(role_cfg['db_schema'])}")
            stmts.append(f"DROP ROLE IF EXISTS {_bq(role_cfg['db_role'])}")
        stmts.append("DROP TABLE IF EXISTS saffron_masking.name_flags")
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.hmac_token")
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.hmac_sha256")
        stmts.append("DROP DATABASE IF EXISTS saffron_masking")
        return stmts
