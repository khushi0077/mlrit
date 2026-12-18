"""Stage 2 live database integration tests for Phase 3 features.

Requires live PostgreSQL 16 and MySQL 8.0 instances with masking applied
(`scan apply --db postgres` and `scan apply --db mysql`).
"""

from __future__ import annotations

import os
import re
import time
from pathlib import Path

import psycopg2
import pymysql
import pytest
import yaml

from pii_scanner import config
from pii_scanner.auth import AuthService, AuthenticationError, AuthorizationError, open_role_connection
from pii_scanner.security_store import MySQLSecurityStore, PostgresSecurityStore
from pii_scanner.services.admin_service import AdminService
from pii_scanner.services.break_glass_service import BreakGlassService
from pii_scanner.services.exposure_service import ExposureMapService
from pii_scanner.services.query_service import QueryService, SQLValidationError

pytestmark = pytest.mark.integration


def _load_env_cfg():
    env_p = Path(__file__).parent.parent / ".env"
    config.load(env_p if env_p.exists() else None)
    return config.settings, config.policy, config.rules


def _pg_owner(s):
    return psycopg2.connect(
        host=s["pg_host"], port=s["pg_port"], dbname=s["pg_db"],
        user=s["pg_user"], password=s["pg_password"],
    )


def _my_root(s):
    return pymysql.connect(
        host=s["mysql_host"], port=s["mysql_port"], database=s["mysql_db"],
        user="root", password=s["mysql_root_password"], charset="utf8mb4",
    )


class TestLiveAuthAndAuditorIsolation:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_live_db_auth_for_all_four_roles_and_auditor_read_only(self, db: str):
        s, policy, _ = _load_env_cfg()
        auth = AuthService(s, policy)

        # Wrong password rejected by DB itself
        with pytest.raises(AuthenticationError):
            auth.authenticate("auditor_vikram", "wrong_pass_123", db)

        aud = auth.authenticate("auditor_vikram", s["role_auditor_password"], db)
        assert aud.role == "Auditor"
        assert aud.auth_source == f"{db}_db"

        # Auditor connection can read role_auditor views, NEVER raw tables
        conn = open_role_connection(aud, s, read_only=True)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT channel FROM role_auditor.transactions LIMIT 1")
                assert cur.fetchone()
                raw_ref = "public.customers" if db == "postgres" else "saffron_bank.customers"
                with pytest.raises(Exception):
                    cur.execute(f"SELECT 1 FROM {raw_ref} LIMIT 1")
        finally:
            conn.close()


class TestLiveBreakGlassPostgreSQLAndMySQL:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_break_glass_db_enforcement_expiry_revocation_and_bypass_resistance(self, db: str):
        s, policy, rules = _load_env_cfg()
        auth = AuthService(s, policy)
        admin = auth.authenticate("admin_anita", s["role_admin_password"], db)
        sup_ravi = auth.authenticate("support_ravi", s["role_support_password"], db)
        sup_neha = auth.authenticate("support_neha", s["role_support_password"], db)
        analyst = auth.authenticate("analyst_kavya", s["role_analyst_password"], db)

        store = auth.get_store(admin)
        admin_svc = AdminService(s, policy, rules, store)
        admin_svc.bootstrap_security_schema(db)
        admin_svc.run_pii_scan(
            admin, db, out_path=Path(f"/tmp/saffron_int_cat_{db}.yaml"), sample_size=100
        )

        # Verify Auditor cannot write to _saffron_sec / saffron_security
        aud = auth.authenticate("auditor_vikram", s["role_auditor_password"], db)
        with pytest.raises(AuthorizationError):
            admin_svc.run_pii_scan(aud, db)

        bg_ravi = BreakGlassService(s, policy, auth.get_store(sup_ravi))
        bg_admin = BreakGlassService(s, policy, auth.get_store(admin))
        # Ensure clean baseline if an earlier run left an active grant
        for existing in bg_admin.list_grants(admin, status="ACTIVE"):
            if existing.requesting_user == "support_ravi":
                bg_admin.revoke_grant(admin, existing.grant_id)

        # Baseline: support_ravi sees masked phone (+91-XXXXX-...)
        def _query_mob(ses):
            c = open_role_connection(ses, s, read_only=True)
            try:
                with c.cursor() as cur:
                    cur.execute("SELECT customer_id, mob_no, emailid FROM customers ORDER BY customer_id LIMIT 1")
                    return cur.fetchone()
            finally:
                c.close()

        cid, mob_before, email_before = _query_mob(sup_ravi)
        assert "XXXXX" in str(mob_before)
        assert str(email_before).startswith("****")

        # 1. Support submits single-field request
        req = bg_ravi.submit_request(
            sup_ravi, db, "customers", "mob_no",
            "Integration test customer phone confirmation",
        )
        # Still masked while PENDING
        _, mob_pending, _ = _query_mob(sup_ravi)
        assert "XXXXX" in str(mob_pending)

        # 2. Direct DB self-approval & direct table tampering MUST fail at DB layer
        c_ravi = open_role_connection(sup_ravi, s, read_only=False)
        try:
            with c_ravi.cursor() as cur:
                with pytest.raises(Exception):
                    if db == "postgres":
                        cur.execute("SELECT public.bg_decide_request(%s, true, 10, 'self', 'BGG-HACK')", (req.request_id,))
                    else:
                        cur.execute("CALL saffron_masking.bg_decide_request(%s, 1, 10, 'self', 'BGG-HACK')", (req.request_id,))
                c_ravi.rollback()
                with pytest.raises(Exception):
                    tbl = "_masking.break_glass_grants" if db == "postgres" else "saffron_masking.break_glass_grants"
                    cur.execute(f"SELECT * FROM {tbl} LIMIT 1")
                c_ravi.rollback()
        finally:
            c_ravi.close()

        # 3. Admin approves for 5 minutes -> ONLY support_ravi sees customers.mob_no revealed!
        _, grant = bg_admin.approve_request(admin, req.request_id, 5, note="Approved for test")
        _, mob_active, email_still_masked = _query_mob(sup_ravi)
        assert "XXXXX" not in str(mob_active)
        assert re.search(r"[6-9]\d{4}", re.sub(r"\D", "", str(mob_active))), (
            f"Expected revealed phone, got {mob_active!r}"
        )
        assert str(email_still_masked).startswith("****"), "Unapproved column emailid must stay masked"

        # Another Support user & Analyst MUST still see masked/hashed data
        _, mob_neha, _ = _query_mob(sup_neha)
        assert "XXXXX" in str(mob_neha)
        c_ana = open_role_connection(analyst, s, read_only=True)
        try:
            with c_ana.cursor() as cur:
                cur.execute("SELECT mob_no FROM customers LIMIT 1")
                assert re.fullmatch(r"[0-9a-f]{64}", str(cur.fetchone()[0]))
        finally:
            c_ana.close()

        # 4. Immediate revocation stops reveal on next query
        bg_admin.revoke_grant(admin, grant.grant_id)
        _, mob_revoked, _ = _query_mob(sup_ravi)
        assert "XXXXX" in str(mob_revoked)

        # 5. Simulate expiry at DB layer -> expired grant never reveals data
        req2 = bg_ravi.submit_request(
            sup_ravi, db, "customers", "mob_no",
            "Integration test expiry verification case",
        )
        _, grant2 = bg_admin.approve_request(admin, req2.request_id, 5)
        _, mob_active2, _ = _query_mob(sup_ravi)
        assert "XXXXX" not in str(mob_active2)
        assert re.search(r"[6-9]\d{4}", re.sub(r"\D", "", str(mob_active2)))

        if db == "postgres":
            c_own = _pg_owner(s)
            with c_own.cursor() as cur:
                cur.execute(
                    "UPDATE _masking.break_glass_grants "
                    "SET created_at = clock_timestamp() - interval '2 minutes', "
                    "    expires_at = clock_timestamp() - interval '1 second' "
                    "WHERE grant_id = %s",
                    (grant2.grant_id,),
                )
            c_own.commit()
            c_own.close()
        else:
            c_own = _my_root(s)
            with c_own.cursor() as cur:
                cur.execute(
                    "UPDATE saffron_masking.break_glass_grants "
                    "SET created_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 2 MINUTE), "
                    "    expires_at = DATE_SUB(UTC_TIMESTAMP(6), INTERVAL 1 SECOND) "
                    "WHERE grant_id = %s",
                    (grant2.grant_id,),
                )
            c_own.commit()
            c_own.close()

        _, mob_expired, _ = _query_mob(sup_ravi)
        assert "XXXXX" in str(mob_expired)


class TestLiveExposureAndAnalystSQL:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_live_exposure_map_and_analyst_sql_guard(self, db: str):
        s, policy, rules = _load_env_cfg()
        auth = AuthService(s, policy)
        admin = auth.authenticate("admin_anita", s["role_admin_password"], db)
        analyst = auth.authenticate("analyst_kavya", s["role_analyst_password"], db)

        exp_svc = ExposureMapService(s, policy, auth.get_store(admin))
        snap = exp_svc.scan_exposure(admin, db)
        assert snap.unique_cards_count == 6000
        assert snap.location_counts.get("transactions.ref_no", 0) == 6881
        assert snap.protection_status["overall"] == "MASKED"

        q_svc = QueryService(s, policy, auth.get_store(analyst))
        res = q_svc.execute_analyst_sql(analyst, "SELECT customer_id, acct_type FROM accounts LIMIT 5")
        assert len(res.rows) == 5
        assert re.fullmatch(r"[0-9a-f]{64}", str(res.rows[0][0]))

        with pytest.raises(SQLValidationError):
            q_svc.execute_analyst_sql(analyst, "SELECT * FROM public.customers LIMIT 1" if db == "postgres" else "SELECT * FROM saffron_bank.customers LIMIT 1")
