"""MySQL masking SQL generator."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from ...config import get_role_password, load_user_roster
from ..freetext_mask import (
    SQL_MASKABLE_TYPES,
    build_mysql_mask_expression,
)
from .base import AbstractSQLGenerator, CatalogEntry, PK_MAP

logger = logging.getLogger(__name__)

_PK_MAP: dict[str, str] = PK_MAP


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
    return (
        f"CASE WHEN LOCATE(' ', TRIM({col_ref})) > 0 "
        f"THEN CONCAT(LEFT(TRIM({col_ref}),1),'*** ',"
        f"LEFT(TRIM(SUBSTRING_INDEX(TRIM({col_ref}),' ',-1)),1),'***') "
        f"ELSE CONCAT(LEFT(TRIM({col_ref}),1),'***') END"
    )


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
        return load_user_roster()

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
        stmts += self._setup_break_glass()
        return stmts

    def _setup_break_glass(self) -> list[str]:
        """Create MySQL DB-enforced break-glass tables, functions, and procedures."""
        return [
            """
            CREATE TABLE IF NOT EXISTS saffron_masking.break_glass_requests (
                request_id      VARCHAR(48) PRIMARY KEY,
                requesting_user VARCHAR(64) NOT NULL,
                database_id     VARCHAR(32) NOT NULL,
                table_name      VARCHAR(64) NOT NULL,
                column_name     VARCHAR(64) NOT NULL,
                justification   TEXT NOT NULL,
                status          VARCHAR(16) NOT NULL,
                requested_at    DATETIME(6) NOT NULL,
                decided_by      VARCHAR(64) NULL,
                decided_at      DATETIME(6) NULL,
                decision_note   TEXT NULL,
                CONSTRAINT chk_bg_req_status CHECK (status IN ('PENDING','APPROVED','REJECTED')),
                CONSTRAINT chk_bg_req_just CHECK (CHAR_LENGTH(TRIM(justification)) >= 10),
                CONSTRAINT chk_bg_req_no_self CHECK (decided_by IS NULL OR decided_by <> requesting_user)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            """
            CREATE TABLE IF NOT EXISTS saffron_masking.break_glass_grants (
                grant_id        VARCHAR(48) PRIMARY KEY,
                request_id      VARCHAR(48) NOT NULL UNIQUE,
                requesting_user VARCHAR(64) NOT NULL,
                approving_admin VARCHAR(64) NOT NULL,
                database_id     VARCHAR(32) NOT NULL,
                table_name      VARCHAR(64) NOT NULL,
                column_name     VARCHAR(64) NOT NULL,
                justification   TEXT NOT NULL,
                created_at      DATETIME(6) NOT NULL,
                expires_at      DATETIME(6) NOT NULL,
                grant_status    VARCHAR(16) NOT NULL,
                revoked_by      VARCHAR(64) NULL,
                revoked_at      DATETIME(6) NULL,
                INDEX ix_bg_grants_active (requesting_user, table_name, column_name, grant_status, expires_at),
                CONSTRAINT fk_bg_grant_req FOREIGN KEY (request_id)
                    REFERENCES saffron_masking.break_glass_requests(request_id),
                CONSTRAINT chk_bg_grant_status CHECK (grant_status IN ('ACTIVE','EXPIRED','REVOKED')),
                CONSTRAINT chk_bg_grant_no_self CHECK (approving_admin <> requesting_user),
                CONSTRAINT chk_bg_grant_window CHECK (expires_at > created_at)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
            """,
            "DROP FUNCTION IF EXISTS saffron_masking.is_break_glass_active",
            """
            CREATE DEFINER = CURRENT_USER FUNCTION saffron_masking.is_break_glass_active(
                p_tbl VARCHAR(64), p_col VARCHAR(64)
            ) RETURNS TINYINT(1) NOT DETERMINISTIC READS SQL DATA SQL SECURITY DEFINER
            BEGIN
                DECLARE v_user VARCHAR(64);
                DECLARE v_ok TINYINT(1) DEFAULT 0;
                SET v_user = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SELECT EXISTS (
                    SELECT 1 FROM saffron_masking.break_glass_grants
                    WHERE requesting_user = v_user
                      AND table_name = p_tbl
                      AND column_name = p_col
                      AND grant_status = 'ACTIVE'
                      AND revoked_at IS NULL
                      AND expires_at > UTC_TIMESTAMP(6)
                ) INTO v_ok;
                RETURN v_ok;
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_masking.bg_submit_request",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_masking.bg_submit_request(
                IN p_req_id VARCHAR(48), IN p_db VARCHAR(32),
                IN p_tbl VARCHAR(64), IN p_col VARCHAR(64), IN p_just TEXT
            )
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_is_support INT DEFAULT 0;
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SELECT COUNT(*) INTO v_is_support FROM mysql.role_edges
                WHERE TO_USER = v_caller AND FROM_USER = 'role_support';
                IF v_is_support = 0 THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Only Support users may submit break-glass requests.';
                END IF;
                IF CHAR_LENGTH(TRIM(COALESCE(p_just, ''))) < 10 THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Mandatory business justification must be at least 10 characters.';
                END IF;
                INSERT INTO saffron_masking.break_glass_requests
                    (request_id, requesting_user, database_id, table_name, column_name,
                     justification, status, requested_at)
                VALUES
                    (p_req_id, v_caller, p_db, p_tbl, p_col,
                     TRIM(p_just), 'PENDING', UTC_TIMESTAMP(6));
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_masking.bg_decide_request",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_masking.bg_decide_request(
                IN p_req_id VARCHAR(48), IN p_approve TINYINT(1),
                IN p_dur_mins INT, IN p_note TEXT, IN p_grant_id VARCHAR(48)
            )
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_is_admin INT DEFAULT 0;
                DECLARE v_req_user VARCHAR(64);
                DECLARE v_db VARCHAR(32);
                DECLARE v_tbl VARCHAR(64);
                DECLARE v_col VARCHAR(64);
                DECLARE v_just TEXT;
                DECLARE v_status VARCHAR(16);
                DECLARE v_now DATETIME(6);
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SET v_now = UTC_TIMESTAMP(6);
                SELECT COUNT(*) INTO v_is_admin FROM mysql.role_edges
                WHERE TO_USER = v_caller AND FROM_USER = 'role_admin';
                IF v_is_admin = 0 THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Only Admin users may decide break-glass requests.';
                END IF;
                SELECT requesting_user, database_id, table_name, column_name, justification, status
                  INTO v_req_user, v_db, v_tbl, v_col, v_just, v_status
                FROM saffron_masking.break_glass_requests WHERE request_id = p_req_id FOR UPDATE;
                IF v_req_user IS NULL THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Break-glass request not found.';
                END IF;
                IF v_status <> 'PENDING' THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Break-glass request already decided.';
                END IF;
                IF v_req_user = v_caller THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Self-approval of break-glass requests is prohibited.';
                END IF;
                UPDATE saffron_masking.break_glass_requests
                SET status = IF(p_approve = 1, 'APPROVED', 'REJECTED'),
                    decided_by = v_caller,
                    decided_at = v_now,
                    decision_note = NULLIF(TRIM(COALESCE(p_note, '')), '')
                WHERE request_id = p_req_id;
                IF p_approve = 1 THEN
                    IF p_dur_mins IS NULL OR p_dur_mins < 1 OR p_dur_mins > 240 THEN
                        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Permitted break-glass duration must be between 1 and 240 minutes.';
                    END IF;
                    INSERT INTO saffron_masking.break_glass_grants
                        (grant_id, request_id, requesting_user, approving_admin, database_id,
                         table_name, column_name, justification, created_at, expires_at, grant_status)
                    VALUES
                        (p_grant_id, p_req_id, v_req_user, v_caller, v_db, v_tbl, v_col,
                         v_just, v_now, DATE_ADD(v_now, INTERVAL p_dur_mins MINUTE), 'ACTIVE');
                END IF;
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_masking.bg_revoke_grant",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_masking.bg_revoke_grant(IN p_grant_id VARCHAR(48))
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_is_admin INT DEFAULT 0;
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SELECT COUNT(*) INTO v_is_admin FROM mysql.role_edges
                WHERE TO_USER = v_caller AND FROM_USER = 'role_admin';
                IF v_is_admin = 0 THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Only Admin users may revoke break-glass grants.';
                END IF;
                UPDATE saffron_masking.break_glass_grants
                SET grant_status = 'REVOKED', revoked_by = v_caller, revoked_at = UTC_TIMESTAMP(6)
                WHERE grant_id = p_grant_id AND grant_status = 'ACTIVE';
                IF ROW_COUNT() = 0 THEN
                    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Active break-glass grant not found.';
                END IF;
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_masking.bg_sync_expired_grants",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_masking.bg_sync_expired_grants()
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_now DATETIME(6);
                SET v_now = UTC_TIMESTAMP(6);
                SELECT grant_id, request_id, requesting_user, approving_admin, database_id,
                       table_name, column_name, justification, created_at, expires_at,
                       'EXPIRED' AS grant_status, revoked_by, revoked_at
                FROM saffron_masking.break_glass_grants
                WHERE grant_status = 'ACTIVE' AND expires_at <= v_now;
                UPDATE saffron_masking.break_glass_grants
                SET grant_status = 'EXPIRED'
                WHERE grant_status = 'ACTIVE' AND expires_at <= v_now;
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_masking.bg_list_requests",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_masking.bg_list_requests(
                IN p_user VARCHAR(64), IN p_status VARCHAR(16), IN p_limit INT
            )
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_priv INT DEFAULT 0;
                DECLARE v_filter_user VARCHAR(64);
                DECLARE v_limit INT DEFAULT 100;
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SET v_filter_user = p_user;
                SET v_limit = LEAST(GREATEST(1, COALESCE(p_limit, 100)), 500);
                SELECT COUNT(*) INTO v_priv FROM mysql.role_edges
                WHERE TO_USER = v_caller AND FROM_USER IN ('role_admin', 'role_auditor');
                IF v_priv = 0 THEN
                    SET v_filter_user = v_caller;
                END IF;
                SELECT request_id, requesting_user, database_id, table_name, column_name,
                       justification, status, requested_at, decided_by, decided_at, decision_note
                FROM saffron_masking.break_glass_requests
                WHERE (v_filter_user IS NULL OR requesting_user = v_filter_user)
                  AND (p_status IS NULL OR status = p_status)
                ORDER BY requested_at DESC
                LIMIT v_limit;
            END
            """,
            "DROP PROCEDURE IF EXISTS saffron_masking.bg_list_grants",
            """
            CREATE DEFINER = CURRENT_USER
            PROCEDURE saffron_masking.bg_list_grants(
                IN p_user VARCHAR(64), IN p_status VARCHAR(16), IN p_limit INT
            )
            SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_priv INT DEFAULT 0;
                DECLARE v_filter_user VARCHAR(64);
                DECLARE v_limit INT DEFAULT 100;
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SET v_filter_user = p_user;
                SET v_limit = LEAST(GREATEST(1, COALESCE(p_limit, 100)), 500);
                UPDATE saffron_masking.break_glass_grants
                SET grant_status = 'EXPIRED'
                WHERE grant_status = 'ACTIVE' AND expires_at <= UTC_TIMESTAMP(6);
                SELECT COUNT(*) INTO v_priv FROM mysql.role_edges
                WHERE TO_USER = v_caller AND FROM_USER IN ('role_admin', 'role_auditor');
                IF v_priv = 0 THEN
                    SET v_filter_user = v_caller;
                END IF;
                SELECT grant_id, request_id, requesting_user, approving_admin, database_id,
                       table_name, column_name, justification, created_at, expires_at,
                       grant_status, revoked_by, revoked_at
                FROM saffron_masking.break_glass_grants
                WHERE (v_filter_user IS NULL OR requesting_user = v_filter_user)
                  AND (p_status IS NULL OR grant_status = p_status)
                ORDER BY created_at DESC
                LIMIT v_limit;
            END
            """,
            "DROP FUNCTION IF EXISTS saffron_masking.bg_is_active_for",
            """
            CREATE DEFINER = CURRENT_USER FUNCTION saffron_masking.bg_is_active_for(
                p_user VARCHAR(64), p_tbl VARCHAR(64), p_col VARCHAR(64)
            ) RETURNS TINYINT(1) NOT DETERMINISTIC READS SQL DATA SQL SECURITY DEFINER
            BEGIN
                DECLARE v_caller VARCHAR(64);
                DECLARE v_priv INT DEFAULT 0;
                DECLARE v_target VARCHAR(64);
                DECLARE v_ok TINYINT(1) DEFAULT 0;
                SET v_caller = SUBSTRING_INDEX(SESSION_USER(), '@', 1);
                SET v_target = p_user;
                SELECT COUNT(*) INTO v_priv FROM mysql.role_edges
                WHERE TO_USER = v_caller AND FROM_USER IN ('role_admin', 'role_auditor');
                IF v_priv = 0 THEN
                    SET v_target = v_caller;
                END IF;
                SELECT EXISTS (
                    SELECT 1 FROM saffron_masking.break_glass_grants
                    WHERE requesting_user = v_target
                      AND table_name = p_tbl
                      AND column_name = p_col
                      AND grant_status = 'ACTIVE'
                      AND revoked_at IS NULL
                      AND expires_at > UTC_TIMESTAMP(6)
                ) INTO v_ok;
                RETURN v_ok;
            END
            """,
        ]

    # ── Roles and users ──────────────────────────────────────────────────────

    def setup_roles(self) -> list[str]:
        stmts: list[str] = []
        s = self._settings
        roles = self._policy._policy.get("roles", [])
        role_cfg_by_name = {rc["name"]: rc for rc in roles}
        for role_cfg in roles:
            stmts.append(f"CREATE ROLE IF NOT EXISTS {_bq(role_cfg['db_role'])}")
        for user in self._users:
            uname = user["username"]
            role_str = user["role"]
            rc = role_cfg_by_name.get(role_str)
            if rc is None:
                continue
            db_role = rc["db_role"]
            pw = get_role_password(s, role_str).replace("'", "''")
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
        expr = self._base_col_expr_mysql(role, entry)
        if role == "Support":
            action = self._policy.resolve(
                role, entry.tag, entry.pii_types, entry.content_kind
            )
            if action.action != "REVEAL":
                col = _bq(entry.column)
                return (
                    f"CASE WHEN saffron_masking.is_break_glass_active('{entry.table}','{entry.column}') = 1 "
                    f"THEN CAST({col} AS CHAR) ELSE ({expr}) END"
                )
        return expr

    def _base_col_expr_mysql(self, role: str, entry: CatalogEntry) -> str:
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
        principals = [f"{_bq(db_role)}"] + [
            f"'{u['username']}'@'%'" for u in self._users if u["role"] == role
        ]
        for p in principals:
            if role == "Support":
                for proc in ("bg_submit_request", "bg_list_requests", "bg_list_grants", "bg_sync_expired_grants"):
                    stmts.append(f"GRANT EXECUTE ON PROCEDURE saffron_masking.{proc} TO {p}")
                stmts.append(f"GRANT EXECUTE ON FUNCTION saffron_masking.bg_is_active_for TO {p}")
            elif role == "Admin":
                for proc in ("bg_decide_request", "bg_revoke_grant", "bg_list_requests", "bg_list_grants", "bg_sync_expired_grants"):
                    stmts.append(f"GRANT EXECUTE ON PROCEDURE saffron_masking.{proc} TO {p}")
                stmts.append(f"GRANT EXECUTE ON FUNCTION saffron_masking.bg_is_active_for TO {p}")
            elif role == "Auditor":
                for proc in ("bg_list_requests", "bg_list_grants", "bg_sync_expired_grants"):
                    stmts.append(f"GRANT EXECUTE ON PROCEDURE saffron_masking.{proc} TO {p}")
                stmts.append(f"GRANT EXECUTE ON FUNCTION saffron_masking.bg_is_active_for TO {p}")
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
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.bg_is_active_for")
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.is_break_glass_active")
        for proc in ("bg_submit_request", "bg_decide_request", "bg_revoke_grant",
                     "bg_sync_expired_grants", "bg_list_requests", "bg_list_grants"):
            stmts.append(f"DROP PROCEDURE IF EXISTS saffron_masking.{proc}")
        stmts.append("DROP TABLE IF EXISTS saffron_masking.break_glass_grants")
        stmts.append("DROP TABLE IF EXISTS saffron_masking.break_glass_requests")
        stmts.append("DROP TABLE IF EXISTS saffron_masking.name_flags")
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.hmac_token")
        stmts.append("DROP FUNCTION IF EXISTS saffron_masking.hmac_sha256")
        stmts.append("DROP DATABASE IF EXISTS saffron_masking")
        return stmts
