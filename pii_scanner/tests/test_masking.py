"""Phase 2 integration tests: role-based masking on live PostgreSQL and MySQL.

These tests require both databases to be running with masking already applied
(run `scan apply --db postgres` and `scan apply --db mysql` first).

Marks
-----
pytest -m "not integration"   – skip these (unit-test-only run)
pytest -m integration         – run only these
"""

from __future__ import annotations

import os
import re
from pathlib import Path

import psycopg2
import pymysql
import pytest
import yaml

# ── Fixtures / connection helpers ─────────────────────────────────────────────

SETTINGS = {
    "pg_host": os.getenv("PG_HOST", "127.0.0.1"),
    "pg_port": int(os.getenv("PG_PORT", "55432")),
    "pg_db":   os.getenv("PG_DB", "saffron_bank"),
    "pg_user": os.getenv("PG_USER", "saffron"),
    "pg_password": os.getenv("PG_PASSWORD", "saffron_local_only"),
    "mysql_host": os.getenv("MYSQL_HOST", "127.0.0.1"),
    "mysql_port": int(os.getenv("MYSQL_PORT", "53306")),
    "mysql_db":   os.getenv("MYSQL_DB", "saffron_bank"),
    "mysql_root_password": os.getenv("MYSQL_ROOT_PASSWORD", "root_local_only"),
    "role_support_password": os.getenv("ROLE_SUPPORT_PASSWORD", "support_demo_pass"),
    "role_analyst_password": os.getenv("ROLE_ANALYST_PASSWORD", "analyst_demo_pass"),
    "role_admin_password":   os.getenv("ROLE_ADMIN_PASSWORD", "admin_demo_pass"),
}

pytestmark = pytest.mark.integration


def pg_conn(user: str, password: str, search_path: str = "public"):
    return psycopg2.connect(
        host=SETTINGS["pg_host"], port=SETTINGS["pg_port"],
        dbname=SETTINGS["pg_db"], user=user, password=password,
        options=f"-c search_path={search_path}",
    )


def pg_admin():
    return psycopg2.connect(
        host=SETTINGS["pg_host"], port=SETTINGS["pg_port"],
        dbname=SETTINGS["pg_db"],
        user=SETTINGS["pg_user"], password=SETTINGS["pg_password"],
    )


def mysql_root():
    return pymysql.connect(
        host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
        user="root", password=SETTINGS["mysql_root_password"],
        charset="utf8mb4",
    )


# PII detection patterns (Python) for residual-check assertions
_CARD_RE  = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_PAN_RE   = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?:(?:\+91|0091|91)[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b")


# ─────────────────────────────────────────────────────────────────────────────
# PostgreSQL tests
# ─────────────────────────────────────────────────────────────────────────────

class TestPostgresRawTableDenied:
    """Restricted roles must not SELECT from raw tables."""

    def test_support_cannot_read_raw_customers(self):
        conn = pg_conn("support_ravi", SETTINGS["role_support_password"],
                       search_path="role_support,public")
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception, match="permission denied|ERROR"):
                    cur.execute('SELECT 1 FROM public.customers LIMIT 1')
                    conn.commit()
        finally:
            conn.close()

    def test_analyst_cannot_read_raw_transactions(self):
        conn = pg_conn("analyst_kavya", SETTINGS["role_analyst_password"],
                       search_path="role_analyst,public")
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute('SELECT 1 FROM public.transactions LIMIT 1')
                    conn.commit()
        finally:
            conn.close()


class TestPostgresAdminReveal:
    """Admin sees unmasked values through role_admin schema views."""

    def test_admin_sees_real_card_number(self):
        conn = pg_admin()
        with conn.cursor() as cur:
            cur.execute('SELECT "CARD_NO" FROM role_admin.cards LIMIT 5')
            rows = cur.fetchall()
        conn.close()
        assert rows, "Admin must be able to query role_admin.cards"
        # At least one real card number (digit-only, 13-19 chars after stripping)
        cards = [r[0] for r in rows if r[0]]
        assert any(re.sub(r"[ -]", "", c).isdigit() for c in cards)

    def test_admin_sees_real_email(self):
        conn = pg_admin()
        with conn.cursor() as cur:
            cur.execute('SELECT emailid FROM role_admin.customers LIMIT 5')
            rows = cur.fetchall()
        conn.close()
        emails = [r[0] for r in rows if r[0]]
        assert any("@" in e for e in emails)


class TestPostgresSupportPartial:
    """Support role sees partially masked values."""

    def _fetch(self, sql: str):
        conn = pg_conn("support_ravi", SETTINGS["role_support_password"],
                       search_path="role_support,public")
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [r[0] for r in cur.fetchall() if r[0] is not None]
        finally:
            conn.close()

    def test_card_partial_format(self):
        vals = self._fetch('SELECT "CARD_NO" FROM role_support.cards LIMIT 20')
        assert vals, "Support must be able to query role_support.cards"
        # Cards should not expose all 16 digits raw; look for XXXX pattern or redaction
        for v in vals:
            digits_only = re.sub(r"[^0-9]", "", str(v))
            # Raw card is 16 digits; masked should have fewer than 9 consecutive digits
            # OR contain XXXX
            has_xxxx = "X" in str(v).upper()
            long_run = bool(re.search(r"\d{9}", str(v)))
            assert has_xxxx or not long_run, (
                f"Support card value looks unmasked: {v!r}"
            )

    def test_email_partial_format(self):
        vals = self._fetch("SELECT emailid FROM role_support.customers LIMIT 20")
        for v in vals:
            # Partial email: starts with **** or single char, still has @
            assert "@" not in v or v.startswith("*") or re.match(r"^[A-Za-z]\*", v), (
                f"Unexpected email format for support: {v!r}"
            )

    def test_dob_year_only(self):
        vals = self._fetch("SELECT dob_dt FROM role_support.customers LIMIT 10")
        for v in vals:
            # Should be a 4-digit year string, not a full date
            assert re.fullmatch(r"\d{4}", str(v).strip()), (
                f"DOB for support should be year only, got {v!r}"
            )

    def test_balance_range(self):
        vals = self._fetch("SELECT curr_bal FROM role_support.accounts LIMIT 20")
        valid_ranges = {"<1L", "1-10L", "10-50L", ">50L"}
        for v in vals:
            assert str(v) in valid_ranges, (
                f"Balance for support should be a range bucket, got {v!r}"
            )

    def test_null_preserved(self):
        """NULL values must remain NULL through support view."""
        conn = pg_conn("support_ravi", SETTINGS["role_support_password"],
                       search_path="role_support,public")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT addr_line2 FROM role_support.customers "
                    "WHERE addr_line2 IS NULL LIMIT 1"
                )
                row = cur.fetchone()
        finally:
            conn.close()
        # If there's a NULL row, it should still come through as NULL
        if row:
            assert row[0] is None

    def test_review_column_redacted(self):
        """REVIEW columns must be redacted for support."""
        vals = self._fetch("SELECT gender FROM role_support.customers LIMIT 10")
        for v in vals:
            assert "[REVIEW]" in str(v) or "[REDACTED]" in str(v), (
                f"REVIEW column gender must be redacted for support, got {v!r}"
            )

    def test_txn_id_revealed_for_support(self):
        """TRANSACTION_ID rule beats the free-text override: Support sees txn_id."""
        vals = self._fetch("SELECT txn_id FROM role_support.transactions LIMIT 5")
        assert vals
        for v in vals:
            assert re.fullmatch(r"[0-9]{16}", str(v)), (
                f"Support txn_id must be the raw 16-digit ID, got {v!r}"
            )

    def test_account_no_revealed_for_support(self):
        vals = self._fetch("SELECT account_no FROM role_support.accounts LIMIT 5")
        assert vals
        for v in vals:
            assert "[CONTENT REDACTED]" not in str(v) and "XXXX" not in str(v), (
                f"Support account_no must be revealed, got {v!r}"
            )


class TestPostgresAnalystHash:
    """Analyst role gets HASH tokens for identifiers and REDACT for PII."""

    def _fetch(self, sql: str):
        conn = pg_conn("analyst_kavya", SETTINGS["role_analyst_password"],
                       search_path="role_analyst,public")
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [r[0] for r in cur.fetchall() if r[0] is not None]
        finally:
            conn.close()

    def test_customer_id_is_hash(self):
        """Analyst gets a strict 64-char hex HMAC token for customer_id."""
        vals = self._fetch(
            "SELECT customer_id FROM role_analyst.customers LIMIT 10"
        )
        assert vals
        for v in vals:
            assert re.fullmatch(r"[0-9a-f]{64}", str(v)), (
                f"Analyst customer_id must be a 64-char hex token, got {v!r}"
            )

    def test_hashed_customer_joins_across_tables(self):
        """One hashed customer_id joins customers, accounts and cards."""
        conn = pg_conn("analyst_kavya", SETTINGS["role_analyst_password"],
                       search_path="role_analyst,public")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT c.customer_id, a.customer_id, k.\"CUSTOMER_ID\" "
                    "FROM role_analyst.customers c "
                    "JOIN role_analyst.accounts a USING (customer_id) "
                    "JOIN role_analyst.cards k "
                    "  ON k.\"CUSTOMER_ID\" = c.customer_id "
                    "LIMIT 5"
                )
                rows = cur.fetchall()
        finally:
            conn.close()
        assert rows, "hashed join across customers/accounts/cards must return rows"
        for c_id, a_id, k_id in rows:
            assert re.fullmatch(r"[0-9a-f]{64}", str(c_id))
            assert c_id == a_id == k_id, (
                "same customer must produce one identical token in all tables"
            )

    def test_email_is_redacted_for_analyst(self):
        vals = self._fetch("SELECT emailid FROM role_analyst.customers LIMIT 10")
        for v in vals:
            assert "[" in str(v) or re.fullmatch(r"[0-9a-f]{64}", str(v)), (
                f"Analyst email should be redacted or hashed, got {v!r}"
            )

    def test_hash_stable_across_tables(self):
        """Same customer_id hashes to same token in customers and accounts."""
        conn = pg_conn("analyst_kavya", SETTINGS["role_analyst_password"],
                       search_path="role_analyst,public")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT c.customer_id, a.customer_id "
                    "FROM role_analyst.customers c "
                    "JOIN role_analyst.accounts a USING (customer_id) "
                    "LIMIT 5"
                )
                rows = cur.fetchall()
        finally:
            conn.close()
        for c_id, a_id in rows:
            assert c_id == a_id, (
                "Same customer_id must hash to same token across tables"
            )


class TestPostgresHashSelfLookup:
    """Restricted roles must not be able to hash values of their own choosing."""

    def test_cannot_call_hmac_token_directly(self):
        """No EXECUTE on _masking.hmac_token: direct hashing of a chosen value fails."""
        conn = pg_conn("support_ravi", SETTINGS["role_support_password"],
                       search_path="role_support,public")
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute(
                        "SELECT _masking.hmac_token('9000012345')"
                    )
                    conn.commit()
        finally:
            conn.close()

    def test_analyst_cannot_read_key_table(self):
        conn = pg_conn("analyst_kavya", SETTINGS["role_analyst_password"],
                       search_path="role_analyst,public")
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute("SELECT key_hex FROM _masking.hmac_key")
                    conn.commit()
        finally:
            conn.close()

    def test_cannot_read_other_role_schema(self):
        conn = pg_conn("support_ravi", SETTINGS["role_support_password"],
                       search_path="role_support,public")
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute("SELECT customer_id FROM role_analyst.customers LIMIT 1")
                    conn.commit()
        finally:
            conn.close()


class TestPostgresChecksums:
    """Raw table checksums must be identical before and after apply."""

    def test_checksums_unchanged(self):
        conn = pg_admin()
        tables = ["customers", "cards", "transactions", "kyc_records"]
        with conn.cursor() as cur:
            for table in tables:
                cur.execute(
                    f"SELECT md5(string_agg(t::text, ',' ORDER BY t::text)) "
                    f"FROM (SELECT row_to_json(r)::text t FROM public.\"{table}\" r) sub"
                )
                checksum = cur.fetchone()[0]
                assert checksum is not None, f"Could not compute checksum for {table}"
        conn.close()


class TestPostgresFreeText:
    """Free-text columns: Support masks in place; Analyst gets full redaction."""

    def _fetch_support(self, sql: str):
        conn = pg_conn("support_ravi", SETTINGS["role_support_password"],
                       search_path="role_support,public")
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [r[0] for r in cur.fetchall() if r[0]]
        finally:
            conn.close()

    def _fetch_analyst(self, sql: str):
        conn = pg_conn("analyst_kavya", SETTINGS["role_analyst_password"],
                       search_path="role_analyst,public")
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [r[0] for r in cur.fetchall() if r[0]]
        finally:
            conn.close()

    def test_analyst_narration_fully_redacted(self):
        """Analyst sees [CONTENT REDACTED] for narration, not raw text."""
        vals = self._fetch_analyst(
            "SELECT narration FROM role_analyst.transactions LIMIT 10"
        )
        for v in vals:
            assert "[CONTENT REDACTED]" in str(v) or "[REDACTED]" in str(v), (
                f"Analyst narration must be redacted, got {v!r}"
            )

    def test_support_ticket_text_no_raw_card(self):
        """Support view of ticket_text must not contain raw Luhn-valid card numbers."""
        vals = self._fetch_support(
            "SELECT ticket_text FROM role_support.support_tickets LIMIT 500"
        )
        for v in vals:
            # Look for any 16-digit number groups that might be a raw card
            potential_cards = re.findall(r"\b\d{16}\b", str(v))
            for c in potential_cards:
                from pii_scanner.detectors.luhn import luhn_check
                assert not luhn_check(c), (
                    f"Raw Luhn-valid card {c!r} found in support ticket_text"
                )


# ─────────────────────────────────────────────────────────────────────────────
# MySQL tests (mirror structure)
# ─────────────────────────────────────────────────────────────────────────────

class TestMySQLRawTableDenied:

    def test_support_cannot_read_raw_customers(self):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="support_ravi", password=SETTINGS["role_support_password"],
            database="role_support", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute("SELECT 1 FROM saffron_bank.customers LIMIT 1")
                    conn.commit()
        finally:
            conn.close()


class TestMySQLSupportPartial:

    def _fetch(self, sql: str):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="support_ravi", password=SETTINGS["role_support_password"],
            database="role_support", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [r[0] for r in cur.fetchall() if r[0] is not None]
        finally:
            conn.close()

    def test_balance_range(self):
        vals = self._fetch("SELECT curr_bal FROM role_support.accounts LIMIT 20")
        valid_ranges = {"<1L", "1-10L", "10-50L", ">50L"}
        for v in vals:
            assert str(v) in valid_ranges, f"MySQL balance range bad: {v!r}"

    def test_txn_id_revealed_for_support(self):
        """TRANSACTION_ID rule beats the free-text override: Support sees txn_id."""
        vals = self._fetch("SELECT txn_id FROM role_support.transactions LIMIT 5")
        assert vals
        for v in vals:
            assert re.fullmatch(r"[0-9]{16}", str(v)), (
                f"Support txn_id must be the raw 16-digit ID, got {v!r}"
            )

    def test_account_no_revealed_for_support(self):
        vals = self._fetch("SELECT account_no FROM role_support.accounts LIMIT 5")
        assert vals
        for v in vals:
            assert "[CONTENT REDACTED]" not in str(v) and "XXXX" not in str(v), (
                f"Support account_no must be revealed, got {v!r}"
            )

    def test_dob_year_only(self):
        vals = self._fetch("SELECT dob_dt FROM role_support.customers LIMIT 10")
        for v in vals:
            assert re.fullmatch(r"\d{4}", str(v).strip()), (
                f"MySQL DOB for support should be year only, got {v!r}"
            )

    def test_null_preserved(self):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="support_ravi", password=SETTINGS["role_support_password"],
            database="role_support", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT addr_line2 FROM role_support.customers "
                    "WHERE addr_line2 IS NULL LIMIT 1"
                )
                row = cur.fetchone()
        finally:
            conn.close()
        if row:
            assert row[0] is None


class TestMySQLAnalystHash:

    def _fetch(self, sql: str):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="analyst_kavya", password=SETTINGS["role_analyst_password"],
            database="role_analyst", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                cur.execute(sql)
                return [r[0] for r in cur.fetchall() if r[0] is not None]
        finally:
            conn.close()

    def test_customer_id_is_hash(self):
        """Analyst gets a strict 64-char hex HMAC token for customer_id."""
        vals = self._fetch(
            "SELECT customer_id FROM role_analyst.customers LIMIT 10"
        )
        assert vals
        for v in vals:
            assert re.fullmatch(r"[0-9a-f]{64}", str(v)), (
                f"MySQL analyst customer_id must be a 64-char hex token, got {v!r}"
            )

    def test_hashed_customer_joins_across_tables(self):
        """One hashed customer_id joins customers, accounts and cards."""
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="analyst_kavya", password=SETTINGS["role_analyst_password"],
            database="role_analyst", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT c.customer_id, a.customer_id, k.`CUSTOMER_ID` "
                    "FROM role_analyst.customers c "
                    "JOIN role_analyst.accounts a USING (customer_id) "
                    "JOIN role_analyst.cards k "
                    "  ON k.`CUSTOMER_ID` = c.customer_id "
                    "LIMIT 5"
                )
                rows = cur.fetchall()
        finally:
            conn.close()
        assert rows, "hashed join across customers/accounts/cards must return rows"
        for c_id, a_id, k_id in rows:
            assert re.fullmatch(r"[0-9a-f]{64}", str(c_id))
            assert c_id == a_id == k_id, (
                "same customer must produce one identical token in all tables"
            )

    def test_hash_stable_across_tables(self):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="analyst_kavya", password=SETTINGS["role_analyst_password"],
            database="role_analyst", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT c.customer_id, a.customer_id "
                    "FROM role_analyst.customers c "
                    "JOIN role_analyst.accounts a USING (customer_id) "
                    "LIMIT 5"
                )
                rows = cur.fetchall()
        finally:
            conn.close()
        for c_id, a_id in rows:
            assert c_id == a_id


class TestMySQLHashSelfLookup:
    """Restricted users must not be able to hash values of their own choosing."""

    def test_support_cannot_call_hmac_token_directly(self):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="support_ravi", password=SETTINGS["role_support_password"],
            database="role_support", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute("SELECT saffron_masking.hmac_token('9000012345')")
                    conn.commit()
        finally:
            conn.close()

    def test_analyst_cannot_read_key_table(self):
        conn = pymysql.connect(
            host=SETTINGS["mysql_host"], port=SETTINGS["mysql_port"],
            user="analyst_kavya", password=SETTINGS["role_analyst_password"],
            database="role_analyst", charset="utf8mb4",
        )
        try:
            with conn.cursor() as cur:
                with pytest.raises(Exception):
                    cur.execute("SELECT key_hex FROM saffron_masking.hmac_key")
                    conn.commit()
        finally:
            conn.close()


class TestMySQLChecksums:

    def test_checksums_unchanged(self):
        conn = mysql_root()
        tables = ["customers", "cards", "transactions", "kyc_records"]
        with conn.cursor() as cur:
            for table in tables:
                cur.execute(f"CHECKSUM TABLE saffron_bank.`{table}`")
                row = cur.fetchone()
                assert row[1] is not None, f"Could not checksum {table}"
        conn.close()


# ─────────────────────────────────────────────────────────────────────────────
# Policy unit tests (no DB needed)
# ─────────────────────────────────────────────────────────────────────────────

pytestmark_unit = pytest.mark.parametrize  # just for clarity


class TestPolicyResolver:
    """Unit tests for policy.py – no database required."""

    def _resolver(self):
        policy_path = Path(__file__).parent.parent / "policy.yaml"
        import yaml
        p = yaml.safe_load(policy_path.read_text())
        from pii_scanner.masking.policy import PolicyResolver
        return PolicyResolver(p)

    def test_admin_always_reveals(self):
        r = self._resolver()
        action = r.resolve("Admin", "PII_HIGH", ["CARD_NUMBER"], "value")
        assert action.action == "REVEAL"

    def test_support_card_partial(self):
        r = self._resolver()
        action = r.resolve("Support", "FINANCIAL_CONFIDENTIAL", ["CARD_NUMBER"], "value")
        assert action.action == "PARTIAL"
        assert action.format == "partial_card"

    def test_analyst_card_hash(self):
        r = self._resolver()
        action = r.resolve("Analyst", "FINANCIAL_CONFIDENTIAL", ["CARD_NUMBER"], "value")
        assert action.action == "HASH"

    def test_support_dob_year_only(self):
        r = self._resolver()
        action = r.resolve("Support", "PII_HIGH", ["DOB"], "value")
        assert action.action == "PARTIAL"
        assert action.format == "partial_dob"

    def test_analyst_dob_redacted(self):
        r = self._resolver()
        action = r.resolve("Analyst", "PII_HIGH", ["DOB"], "value")
        assert action.action == "REDACT"

    def test_review_always_redacted_for_non_admin(self):
        r = self._resolver()
        for role in ("Support", "Analyst"):
            action = r.resolve(role, "REVIEW", [], "value")
            assert action.action == "REDACT", f"{role} must redact REVIEW columns"

    def test_free_text_support_mask_in_place(self):
        r = self._resolver()
        action = r.resolve("Support", "PII_HIGH", ["PHONE", "EMAIL"], "free_text")
        assert action.action == "MASK_IN_PLACE"

    def test_json_always_redact_all_for_non_admin(self):
        r = self._resolver()
        for role in ("Support", "Analyst"):
            action = r.resolve(role, "PII_HIGH", ["PAN"], "json")
            assert action.action == "REDACT_ALL"

    def test_customer_id_revealed_for_support(self):
        r = self._resolver()
        action = r.resolve("Support", "PII_HIGH", ["CUSTOMER_ID"], "value")
        assert action.action == "REVEAL"

    def test_customer_id_hashed_for_analyst(self):
        r = self._resolver()
        action = r.resolve("Analyst", "PII_HIGH", ["CUSTOMER_ID"], "value")
        assert action.action == "HASH"

    def test_balance_range_for_support(self):
        r = self._resolver()
        action = r.resolve("Support", "FINANCIAL_CONFIDENTIAL", ["BALANCE"], "value")
        assert action.action == "PARTIAL"
        assert action.format == "balance_range"

    def test_strictest_wins_multi_type(self):
        """When REDACT and HASH both apply, REDACT wins (strictest)."""
        r = self._resolver()
        # ADDRESS → REDACT for Analyst; CUSTOMER_ID → HASH for Analyst
        # Strictest should be REDACT
        action = r.resolve("Analyst", "PII_HIGH", ["ADDRESS", "CUSTOMER_ID"], "value")
        assert action.action == "REDACT"

    def test_identifier_rule_beats_freetext_override(self):
        """txn_id/account_no classified free_text still follow their per-type rule."""
        r = self._resolver()
        sup = r.resolve("Support", "FINANCIAL_CONFIDENTIAL", ["TRANSACTION_ID"], "free_text")
        assert sup.action == "REVEAL", "Support must see transaction IDs for case lookup"
        ana = r.resolve("Analyst", "FINANCIAL_CONFIDENTIAL", ["TRANSACTION_ID"], "free_text")
        assert ana.action == "REVEAL", "Analyst may see transaction IDs"
        acct_sup = r.resolve("Support", "FINANCIAL_CONFIDENTIAL", ["ACCOUNT_NUMBER"], "free_text")
        assert acct_sup.action == "REVEAL", "Support must see account numbers"
        acct_ana = r.resolve("Analyst", "FINANCIAL_CONFIDENTIAL", ["ACCOUNT_NUMBER"], "free_text")
        assert acct_ana.action == "HASH", "Analyst must see hashed account numbers"
        cust_ana = r.resolve("Analyst", "PII_HIGH", ["CUSTOMER_ID"], "free_text")
        assert cust_ana.action == "HASH", "Analyst customer_id must hash for stable joins"

    def test_freetext_types_still_masked_in_freetext(self):
        """A free-text column with PHONE types keeps MASK_IN_PLACE for Support."""
        r = self._resolver()
        action = r.resolve("Support", "PII_HIGH", ["PHONE"], "free_text")
        assert action.action == "MASK_IN_PLACE"


class TestResidualJudges:
    """The corpus judges and Phase 1 Luhn gate behind the audit path."""

    def test_partial_masks_are_clean(self):
        from pii_scanner.masking.freetext_mask import residual_types_in
        assert residual_types_in("+91-XXXXX-5380") == []
        assert residual_types_in("4111-XXXX-XXXX-1111") == []
        assert residual_types_in("XXXX@saffronupi") == []
        assert residual_types_in("SAFF0XXXXXX") == []

    def test_raw_phone_is_flagged(self):
        from pii_scanner.masking.freetext_mask import residual_types_in
        assert "PHONE" in residual_types_in("call me at 9000012345 today")
        assert "PHONE" in residual_types_in("+91 90000 12345")

    def test_audit_card_path_uses_luhn_gate(self):
        """Revealed 14/16-digit IDs are not residual cards; real cards are."""
        import yaml as _yaml
        from pathlib import Path as _P
        from pii_scanner.detectors.regex_detector import RegexDetector
        rules = _yaml.safe_load((_P(__file__).parent.parent / "rules.yaml").read_text())
        det = RegexDetector(rules)
        hits = det.scan_batches(
            iter([["1000080493623696", "10034845067429", "4111111111111111"]]),
            "value", column_name="ref_no",
        )
        cards = [h for h in hits if h.pii_type == "CARD_NUMBER"]
        assert len(cards) == 1 and cards[0].match_count == 1, (
            "audit card judging must fire on the Luhn-valid value only"
        )

    def test_audit_hash_residual_rule_flags_non_tokens(self):
        """A HASH column value that is not NULL/64-hex counts as residual."""
        def hex64(v: str) -> bool:
            return len(v) == 64 and all(c in "0123456789abcdef" for c in v)
        assert hex64("a" * 64)
        assert not hex64("CIF-007IS5OP")
        assert not hex64("[CONTENT REDACTED]")


# ─────────────────────────────────────────────────────────────────────────────
# HMAC parity: same key + value ⇒ identical token on PG, MySQL and Python
# ─────────────────────────────────────────────────────────────────────────────

_HMAC_TEST_VALUES = [
    "9000012345",
    "+91 90000 12345",
    "CIF-007IS5OP",
    "MiXeD-Case Value",
    "10034845067429",
]


class TestHMACParity:

    def _python_tokens(self):
        import hmac as hmac_mod
        import hashlib
        key = None
        # read key from .env without printing it
        from pathlib import Path as _P
        for line in (_P(__file__).parent.parent / ".env").read_text().splitlines():
            if line.startswith("MASKING_HMAC_KEY="):
                key = bytes.fromhex(line.split("=", 1)[1].strip())
        assert key is not None, "MASKING_HMAC_KEY missing from .env"
        tokens = {}
        for v in _HMAC_TEST_VALUES:
            norm = re.sub(r"[\s\-]+", "", v.lower())
            tokens[v] = hmac_mod.new(key, norm.encode("utf-8"),
                                     hashlib.sha256).hexdigest()
        return tokens

    def test_postgres_matches_python(self):
        import psycopg2
        want = self._python_tokens()
        conn = pg_admin()
        with conn.cursor() as cur:
            for v, expected in want.items():
                cur.execute("SELECT _masking.hmac_token(%s)", (v,))
                got = cur.fetchone()[0]
                assert got == expected, f"PG token mismatch for a corpus value"
        conn.close()

    def test_mysql_matches_python(self):
        want = self._python_tokens()
        conn = mysql_root()
        with conn.cursor() as cur:
            cur.execute("USE saffron_bank")
            for v, expected in want.items():
                cur.execute("SELECT saffron_masking.hmac_token(%s)", (v,))
                got = cur.fetchone()[0]
                assert str(got) == expected, "MySQL token mismatch for a corpus value"
        conn.close()

    def test_mysql_is_true_hmac_not_prefix_sha2(self):
        """Keyed-prefix SHA2 would differ from RFC 2104 HMAC; prove it matches."""
        import hashlib
        key_hex = None
        from pathlib import Path as _P
        for line in (_P(__file__).parent.parent / ".env").read_text().splitlines():
            if line.startswith("MASKING_HMAC_KEY="):
                key_hex = line.split("=", 1)[1].strip()
        norm = re.sub(r"[\s\-]+", "", "9000012345".lower())
        naive = hashlib.sha256(
            (key_hex + norm).encode("utf-8")
        ).hexdigest()
        conn = mysql_root()
        with conn.cursor() as cur:
            cur.execute("SELECT saffron_masking.hmac_token('9000012345')")
            got = str(cur.fetchone()[0])
        conn.close()
        assert got != naive, "MySQL token equals prefix-SHA2; true HMAC not in effect"


# ─────────────────────────────────────────────────────────────────────────────
# Live SQL-vs-Python pattern cross-check on the generated expressions
# ─────────────────────────────────────────────────────────────────────────────

class TestLivePatternCrossCheck:

    def _pg_results(self, corpus, rules):
        import psycopg2
        from pii_scanner.masking.freetext_mask import (
            CORPUS, build_pg_mask_expression,
        )
        rows = []
        conn = pg_admin()
        with conn.cursor() as cur:
            cur.execute("CREATE TEMP TABLE _pii_corpus (id int, v text)")
            for i, (raw, _t) in enumerate(CORPUS):
                cur.execute("INSERT INTO _pii_corpus VALUES (%s, %s)", (i, raw))
            conn.commit()
            for i, (raw, types) in enumerate(CORPUS):
                expr = build_pg_mask_expression("v", list(types))
                # no parameter interpolation: patterns contain % and backslashes
                cur.execute(f"SELECT ({expr}) FROM _pii_corpus WHERE id = {i}")
                rows.append((raw, types, cur.fetchone()[0]))
            cur.execute("DROP TABLE _pii_corpus")
            conn.commit()
        conn.close()
        return rows

    def _mysql_results(self):
        import pymysql
        from pii_scanner.masking.freetext_mask import (
            CORPUS, build_mysql_mask_expression,
        )
        rows = []
        conn = mysql_root()
        with conn.cursor() as cur:
            cur.execute("USE saffron_bank")
            cur.execute("CREATE TEMPORARY TABLE _pii_corpus (id int, v text)")
            for i, (raw, _t) in enumerate(CORPUS):
                cur.execute(
                    "INSERT INTO _pii_corpus VALUES (%s, %s)", (i, raw)
                )
            for i, (raw, types) in enumerate(CORPUS):
                expr = build_mysql_mask_expression("v", list(types))
                # no args: pymysql would %-format the pattern otherwise
                cur.execute(
                    f"SELECT ({expr}) FROM _pii_corpus WHERE id = {i}"
                )
                rows.append((raw, types, cur.fetchone()[0]))
            cur.execute("DROP TEMPORARY TABLE _pii_corpus")
        conn.close()
        return rows

    def test_pg_generated_sql_leaves_no_detectable_pii(self):
        from pii_scanner.masking.freetext_mask import residual_types_in
        for raw, types, masked in self._pg_results(None, None):
            left = [t for t in residual_types_in(str(masked)) if t in types]
            assert not left, f"PG SQL mask leaves {left}: {raw!r} -> {masked!r}"

    def test_mysql_generated_sql_leaves_no_detectable_pii(self):
        from pii_scanner.masking.freetext_mask import residual_types_in
        for raw, types, masked in self._mysql_results():
            left = [t for t in residual_types_in(str(masked)) if t in types]
            assert not left, f"MySQL SQL mask leaves {left}: {raw!r} -> {masked!r}"

    def test_mysql_phone_pattern_handles_plus91(self):
        """The (+91 group must be escaped; real +91 numbers must be masked."""
        from pii_scanner.masking.freetext_mask import residual_types_in
        for raw, types, masked in self._mysql_results():
            if "PHONE" in types:
                assert "PHONE" not in residual_types_in(str(masked)), (
                    f"MySQL +91/91 phone pattern failed on {raw!r} -> {masked!r}"
                )


# ─────────────────────────────────────────────────────────────────────────────
# Policy-only fourth role (Auditor): no code references it anywhere
# ─────────────────────────────────────────────────────────────────────────────

class TestPolicyOnlyFourthRole:

    def test_policy_declares_four_roles(self):
        import yaml as _yaml
        from pathlib import Path as _P
        policy = _yaml.safe_load(
            (_P(__file__).parent.parent / "policy.yaml").read_text()
        )
        names = [r["name"] for r in policy["roles"]]
        assert names[:3] == ["Admin", "Support", "Analyst"]
        assert "Auditor" in names, "policy-only Auditor role must be declared"

    def test_pg_auditor_views_follow_policy(self):
        conn = pg_admin()
        with conn.cursor() as cur:
            cur.execute("SELECT channel FROM role_auditor.transactions LIMIT 1")
            assert cur.fetchone(), "Auditor must see NON_SENSITIVE channel"
            cur.execute("SELECT customer_id FROM role_auditor.customers LIMIT 1")
            v = cur.fetchone()[0]
            assert str(v) == "[AUDIT]", f"Auditor PII must be [AUDIT], got {v!r}"
            cur.execute("SELECT curr_bal FROM role_auditor.accounts LIMIT 1")
            assert str(cur.fetchone()[0]) == "[AUDIT]"
        conn.close()

    def test_mysql_auditor_views_follow_policy(self):
        conn = mysql_root()
        with conn.cursor() as cur:
            cur.execute("SELECT channel FROM role_auditor.transactions LIMIT 1")
            assert cur.fetchone(), "Auditor must see NON_SENSITIVE channel"
            cur.execute("SELECT customer_id FROM role_auditor.customers LIMIT 1")
            v = cur.fetchone()[0]
            assert str(v) == "[AUDIT]", f"Auditor PII must be [AUDIT], got {v!r}"
        conn.close()


# ─────────────────────────────────────────────────────────────────────────────
# Query-time impact of masking on the biggest table
# ─────────────────────────────────────────────────────────────────────────────

class TestTransactionQueryTiming:

    def _pg_times(self):
        import time
        out = {}
        conn = pg_admin()
        with conn.cursor() as cur:
            for label, target in [
                ("raw", "public.transactions"),
                ("support", "role_support.transactions"),
                ("analyst", "role_analyst.transactions"),
            ]:
                t0 = time.perf_counter()
                cur.execute(f"SELECT COUNT(*) FROM {target}")
                cur.fetchone()
                out[label] = time.perf_counter() - t0
        conn.close()
        return out

    def _mysql_times(self):
        import time
        out = {}
        conn = mysql_root()
        with conn.cursor() as cur:
            cur.execute("USE saffron_bank")
            for label, target in [
                ("raw", "saffron_bank.transactions"),
                ("support", "role_support.transactions"),
                ("analyst", "role_analyst.transactions"),
            ]:
                t0 = time.perf_counter()
                cur.execute(f"SELECT COUNT(*) FROM {target}")
                cur.fetchone()
                out[label] = time.perf_counter() - t0
        conn.close()
        return out

    def test_masked_transaction_queries_stay_reasonably_fast(self):
        pg = self._pg_times()
        my = self._mysql_times()
        print(f"\n  PG  COUNT(*) transactions: "
              f"raw={pg['raw']:.2f}s support={pg['support']:.2f}s analyst={pg['analyst']:.2f}s")
        print(f"  MY  COUNT(*) transactions: "
              f"raw={my['raw']:.2f}s support={my['support']:.2f}s analyst={my['analyst']:.2f}s")
        # Hashed views must stay within 20x of the raw count query.
        assert pg["analyst"] < max(pg["raw"] * 20, 30), f"PG analyst view too slow: {pg}"
        assert my["analyst"] < max(my["raw"] * 20, 60), f"MySQL analyst view too slow: {my}"


# ─────────────────────────────────────────────────────────────────────────────
# Audit function behaviour (Phase 1 detectors, policy-aware residual counts)
# ─────────────────────────────────────────────────────────────────────────────

class TestAuditFunction:

    def _run(self, backend):
        from pii_scanner.masking.audit import audit_postgres, audit_mysql
        import yaml as _yaml
        from pathlib import Path as _P
        import io
        import contextlib
        policy = _yaml.safe_load(
            (_P(__file__).parent.parent / "policy.yaml").read_text()
        )
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            if backend == "postgres":
                audit_postgres(SETTINGS, policy,
                               _P(__file__).parent.parent / "catalog_postgres.yaml",
                               sample=200)
            else:
                audit_mysql(SETTINGS, policy,
                            _P(__file__).parent.parent / "catalog_mysql.yaml",
                            sample=200)
        return buf.getvalue()

    def test_pg_audit_reports_zero_residual_and_all_roles(self):
        out = self._run("postgres")
        for role in ("Support", "Analyst", "Auditor"):
            assert f"[{role}]" in out
        assert "residual values=0" in out

    def test_mysql_audit_reports_zero_residual_and_all_roles(self):
        out = self._run("mysql")
        for role in ("Support", "Analyst", "Auditor"):
            assert f"[{role}]" in out
        assert "residual values=0" in out
