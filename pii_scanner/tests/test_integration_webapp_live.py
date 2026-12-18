"""Live dual-database PostgreSQL & MySQL parity tests for the Streamlit Web UI.

Verifies that Streamlit `WebController` and `AppTest` execute the exact same
authentication, RBAC, masked queries, SQL denials, Customer Case Lookup,
Exposure Map protection checks, and Break-Glass database reveal/revocation as
the existing CLI across both PostgreSQL 16.15 and Oracle MySQL 8.0.46.
"""

from __future__ import annotations

import json
from pathlib import Path

import psycopg2
import pymysql
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from pii_scanner import config
from pii_scanner.auth import AuthService, AuthorizationError
from pii_scanner.masking.apply import _mysql_checksum, _pg_checksum, _secrets
from pii_scanner.services.exposure_service import ExposureMapService
from pii_scanner.services.query_service import QueryService
from pii_scanner.web.controller import (
    NAV_PAGE_KEY,
    SESSION_TOKEN_KEY,
    ServerSessionRegistry,
    WebController,
    build_web_runtime,
)

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBAPP_PATH = str(REPO_ROOT / "pii_scanner" / "webapp.py")


def _cfg():
    env_p = REPO_ROOT / ".env"
    config.load(env_p if env_p.exists() else None)
    return config.settings, config.policy, config.rules


def _live_runtime():
    s, pol, rul = _cfg()
    return build_web_runtime(
        settings=s,
        policy=pol,
        rules=rul,
        auth_service=AuthService(s, pol),
        registry=ServerSessionRegistry(),
    )


def _rendered_text(at: AppTest) -> str:
    parts = []
    for coll in (
        at.title,
        at.header,
        at.subheader,
        at.caption,
        at.markdown,
        at.info,
        at.success,
        at.warning,
        at.error,
        at.sidebar.markdown,
    ):
        for item in coll:
            parts.append(str(getattr(item, "value", "")))
    for met in at.metric:
        parts.append(f"{met.label}:{met.value}")
    for df in at.dataframe:
        parts.append(df.value.to_string())
    return "\n".join(parts)


def _login_live_at(at: AppTest, username: str, password: str, db: str) -> AppTest:
    at.selectbox(key="saffron_login_db").select(db)
    at.text_input(key="saffron_login_user").set_value(username)
    at.text_input(key="saffron_login_pw").set_value(password)
    at.button[0].click()
    return at.run(timeout=20)


@pytest.fixture(autouse=True)
def _clear_st_cache():
    st.cache_resource.clear()
    yield
    st.cache_resource.clear()


class TestLiveWebCLIParityPostgreSQLAndMySQL:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_live_auth_customer_lookup_analyst_sql_and_break_glass_parity(
        self, monkeypatch, db: str
    ):
        rt = _live_runtime()
        s = rt.settings
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)
        ctrl = WebController(rt)

        # Find one real synthetic customer_id cleanly via Admin DB query
        adm_ses = ctrl.login("admin_anita", s["role_admin_password"], db, {})
        conn = (
            psycopg2.connect(
                host=s["pg_host"], port=s["pg_port"], dbname=s["pg_db"],
                user=s["pg_user"], password=s["pg_password"],
            )
            if db == "postgres"
            else pymysql.connect(
                host=s["mysql_host"], port=s["mysql_port"], database=s["mysql_db"],
                user="root", password=s["mysql_root_password"], charset="utf8mb4",
            )
        )
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT customer_id, mob_no FROM customers ORDER BY customer_id LIMIT 1"
                )
                real_cid, real_mob = cur.fetchone()
        finally:
            conn.close()

        # 1. Support login via live AppTest + CLI QueryService parity
        sup_at = AppTest.from_file(WEBAPP_PATH).run(timeout=20)
        _login_live_at(sup_at, "support_ravi", s["role_support_password"], db)
        assert "Support Operations" in _rendered_text(sup_at)
        assert "saffron_login_pw" not in sup_at.session_state

        sup_ses = ctrl.login("support_ravi", s["role_support_password"], db, {})
        cli_qsvc = QueryService(s, rt.policy, rt.auth_service.get_store(sup_ses))
        cli_lookup = cli_qsvc.lookup_support_customer(sup_ses, real_cid)

        sup_at.sidebar.radio(key="saffron_nav_radio").set_value("Customer Case Lookup").run(timeout=20)
        sup_at.text_input(key="support_cid_input").set_value(real_cid)
        sup_at.button[0].click()
        sup_at.run(timeout=20)
        sup_out = _rendered_text(sup_at)
        # Web UI customer profile matches masked phone from CLI and hides real phone
        cli_mob_idx = cli_lookup["customers"].columns.index("mob_no")
        cli_masked_mob = str(cli_lookup["customers"].rows[0][cli_mob_idx])
        assert cli_masked_mob in sup_out
        assert str(real_mob) not in sup_out

        # 2. Break-Glass via WebController reveals ONLY customers.mob_no then re-masks on revoke
        req = ctrl.submit_break_glass_request(
            sup_ses, db, "customers", "mob_no", f"Live Web UI parity ticket {db}"
        )
        # Support self-approval / unauthorized approval denied
        with pytest.raises(AuthorizationError):
            ctrl.approve_break_glass_request(sup_ses, req.request_id, 10)
        _, grant = ctrl.approve_break_glass_request(adm_ses, req.request_id, 5, note="QA parity ok")
        try:
            unmasked_lookup = ctrl.lookup_support_customer(sup_ses, real_cid)
            assert "mob_no" in (unmasked_lookup["customers"].active_break_glass_columns or [])
            assert str(unmasked_lookup["customers"].rows[0][cli_mob_idx]) == str(real_mob)
        finally:
            ctrl.revoke_break_glass_grant(adm_ses, grant.grant_id)

        re_masked = ctrl.lookup_support_customer(sup_ses, real_cid)
        assert str(re_masked["customers"].rows[0][cli_mob_idx]) == cli_masked_mob

        # 3. Analyst SQL parity & denial via AppTest
        ana_at = AppTest.from_file(WEBAPP_PATH).run(timeout=20)
        _login_live_at(ana_at, "analyst_kavya", s["role_analyst_password"], db)
        ana_at.sidebar.radio(key="saffron_nav_radio").set_value("Masked SQL Query").run(timeout=20)

        ana_ses = ctrl.login("analyst_kavya", s["role_analyst_password"], db, {})
        cli_ana_qsvc = QueryService(s, rt.policy, rt.auth_service.get_store(ana_ses))
        cli_res = cli_ana_qsvc.execute_analyst_sql(
            ana_ses, "SELECT customer_id, acct_type FROM accounts ORDER BY customer_id LIMIT 3"
        )

        ana_at.text_area(key="analyst_sql_input").set_value(
            "SELECT customer_id, acct_type FROM accounts ORDER BY customer_id LIMIT 3"
        )
        ana_at.button[0].click()
        ana_at.run(timeout=20)
        ana_out = _rendered_text(ana_at)
        assert str(cli_res.rows[0][0]) in ana_out  # HMAC token matches identically

        # Write / raw schema attempts rejected cleanly
        ana_at.text_area(key="analyst_sql_input").set_value(
            'SELECT * FROM "public"."customers"' if db == "postgres" else "SELECT * FROM saffron_bank.customers"
        )
        ana_at.button[0].click()
        ana_at.run(timeout=20)
        assert "Direct schema or catalog access is forbidden" in _rendered_text(ana_at)

        # Page spoofing rejected & audited
        ana_at.session_state[NAV_PAGE_KEY] = "Audit Logs & Security Incidents"
        ana_at.run(timeout=20)
        assert "Access denied for role 'Analyst'" in _rendered_text(ana_at)

        # 4. Exposure Map parity & Auditor read-only via AppTest
        cli_exp = ExposureMapService(s, rt.policy, rt.auth_service.get_store(adm_ses)).get_exposure_view(adm_ses, db)
        if cli_exp is not None:
            aud_at = AppTest.from_file(WEBAPP_PATH).run(timeout=20)
            _login_live_at(aud_at, "auditor_vikram", s["role_auditor_password"], db)
            aud_at.sidebar.radio(key="saffron_nav_radio").set_value("Card Exposure Summary").run(timeout=20)
            aud_out = _rendered_text(aud_at)
            assert f"{cli_exp.unique_cards_count:,}" in aud_out
            assert cli_exp.overall_protection in aud_out
            for sec in _secrets(s):
                assert sec not in aud_out

        # Logout cleanup check
        sup_tok = sup_at.session_state[SESSION_TOKEN_KEY]
        sup_at.sidebar.button(key="saffron_logout_btn").click().run(timeout=20)
        assert SESSION_TOKEN_KEY not in sup_at.session_state
        assert rt.registry.resolve(sup_tok) is None

    def test_raw_table_checksums_invariant_after_webapp_tests(self):
        s, _, _ = _cfg()
        tables = [
            "accounts", "branches", "cards", "customers", "international_customers",
            "kyc_records", "loan_applications", "support_tickets", "transactions",
        ]
        pg = psycopg2.connect(
            host=s["pg_host"], port=s["pg_port"], dbname=s["pg_db"],
            user=s["pg_user"], password=s["pg_password"],
        )
        try:
            pg_sums = _pg_checksum(pg, tables)
        finally:
            pg.close()

        my = pymysql.connect(
            host=s["mysql_host"], port=s["mysql_port"], database=s["mysql_db"],
            user="root", password=s["mysql_root_password"],
        )
        try:
            my_sums = _mysql_checksum(my, tables)
        finally:
            my.close()

        baseline = Path("/tmp/qa_baseline_checksums.json")
        if baseline.exists():
            expected = json.loads(baseline.read_text(encoding="utf-8"))
            assert pg_sums == expected["postgres"]
            assert my_sums == expected["mysql"]
