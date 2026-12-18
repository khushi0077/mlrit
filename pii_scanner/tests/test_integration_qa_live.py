"""Live adversarial, concurrency, RBAC, alert, Exposure, and CLI QA tests
against both PostgreSQL 16.15 and Oracle MySQL 8.0.46.
"""

from __future__ import annotations

import concurrent.futures
import io
import json
import re
from pathlib import Path
from typing import Iterator

import psycopg2
import pymysql
import pytest
from rich.console import Console

from pii_scanner import config
from pii_scanner.alerts.service import SecurityAlertService
from pii_scanner.auth import AuthService, AuthenticationError, AuthorizationError, open_role_connection
from pii_scanner.crypto import compute_hmac_token
from pii_scanner.masking.apply import _mysql_checksum, _pg_checksum, redact_secrets, _secrets
from pii_scanner.security_store import new_id
from pii_scanner.services.admin_service import AdminService
from pii_scanner.services.break_glass_service import BreakGlassService
from pii_scanner.services.exposure_service import ExposureMapService
from pii_scanner.services.query_service import QueryService, SQLValidationError
from pii_scanner.ui.app import SaffronCLIApp
from pii_scanner.ui.console import UIRenderer

pytestmark = pytest.mark.integration


def _cfg():
    env_p = Path(__file__).parent.parent / ".env"
    config.load(env_p if env_p.exists() else None)
    return config.settings, config.policy, config.rules


class _ScriptedUI(UIRenderer):
    def __init__(self, answers: list[str]) -> None:
        self._buf = io.StringIO()
        super().__init__(Console(file=self._buf, width=120, force_terminal=False, color_system=None))
        self._answers: Iterator[str] = iter(answers)

    @property
    def output(self) -> str:
        return self._buf.getvalue()

    def ask_text(self, label: str, *, default: str | None = None, password: bool = False) -> str:
        val = next(self._answers)
        return default if (val == "" and default is not None) else val

    def ask_confirm(self, label: str, *, default: bool = False) -> bool:
        val = next(self._answers).strip().lower()
        if not val:
            return default
        return val in ("y", "yes", "true", "1")

    def print_menu(self, title: str, options, *, back: bool = False) -> str:
        super_console = self.console
        super_console.print(f"MENU: {title}")
        return next(self._answers)


class TestLiveCrossRolePolicyAndConcurrency:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_four_role_same_query_semantics_and_hmac_cross_db(self, db: str):
        s, policy, _ = _cfg()
        auth = AuthService(s, policy)
        sessions = {
            "Admin": auth.authenticate("admin_anita", s["role_admin_password"], db),
            "Support": auth.authenticate("support_ravi", s["role_support_password"], db),
            "Analyst": auth.authenticate("analyst_kavya", s["role_analyst_password"], db),
            "Auditor": auth.authenticate("auditor_vikram", s["role_auditor_password"], db),
        }
        expected_ana_cid = compute_hmac_token("", s["hmac_key"])  # updated below once adm_cid fetched
        rows: dict[str, tuple] = {}
        for role in ("Admin", "Support", "Auditor"):
            conn = open_role_connection(sessions[role], s, read_only=True)
            try:
                with conn.cursor() as cur:
                    cur.execute(
                        "SELECT customer_id, cust_nm, mob_no, emailid, dob_dt, segment "
                        "FROM customers ORDER BY customer_id LIMIT 1"
                    )
                    rows[role] = cur.fetchone()
            finally:
                conn.close()

        adm_cid, adm_nm, adm_mob, adm_email, adm_dob, adm_seg = rows["Admin"]
        expected_ana_cid = compute_hmac_token(str(adm_cid), s["hmac_key"])
        conn = open_role_connection(sessions["Analyst"], s, read_only=True)
        try:
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT customer_id, cust_nm, mob_no, emailid, dob_dt, segment "
                    "FROM customers WHERE customer_id = %s LIMIT 1",
                    (expected_ana_cid,),
                )
                rows["Analyst"] = cur.fetchone()
        finally:
            conn.close()

        sup_cid, sup_nm, sup_mob, sup_email, sup_dob, sup_seg = rows["Support"]
        ana_cid, ana_nm, ana_mob, ana_email, ana_dob, ana_seg = rows["Analyst"]
        aud_cid, aud_nm, aud_mob, aud_email, aud_dob, aud_seg = rows["Auditor"]

        # Non-sensitive revealed consistently for all 4 roles
        assert adm_seg == sup_seg == ana_seg == aud_seg
        # Support sees partial PII + raw customer_id
        assert sup_cid == adm_cid
        assert "***" in str(sup_nm) and str(sup_nm) != str(adm_nm)
        assert "XXXXX" in str(sup_mob)
        assert str(sup_email).startswith("****@")
        assert re.fullmatch(r"\d{4}", str(sup_dob))
        # Analyst sees exact Python HMAC token for hashed columns + redacted text tokens
        assert ana_cid == expected_ana_cid
        assert ana_mob == compute_hmac_token(str(adm_mob), s["hmac_key"])
        assert ana_nm == "[NAME]" and ana_dob == "[DOB]"
        # Auditor sees [AUDIT] on protected fields and raw segment
        assert aud_cid == "[AUDIT]" and aud_mob == "[AUDIT]" and aud_email == "[AUDIT]"

    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_concurrent_role_queries_succeed_cleanly(self, db: str):
        s, policy, _ = _cfg()
        auth = AuthService(s, policy)
        sup = auth.authenticate("support_ravi", s["role_support_password"], db)
        ana = auth.authenticate("analyst_kavya", s["role_analyst_password"], db)
        aud = auth.authenticate("auditor_vikram", s["role_auditor_password"], db)

        def _query(ses, sql):
            c = open_role_connection(ses, s, read_only=True)
            try:
                with c.cursor() as cur:
                    cur.execute(sql)
                    return cur.fetchall()
            finally:
                c.close()

        tasks = [
            (sup, "SELECT customer_id, mob_no FROM customers LIMIT 10"),
            (ana, "SELECT account_no, amount_inr FROM transactions LIMIT 10"),
            (aud, "SELECT channel, txn_status FROM transactions LIMIT 10"),
        ] * 4
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            futs = [pool.submit(_query, ses, q) for ses, q in tasks]
            results = [f.result() for f in futs]
        assert all(len(r) == 10 for r in results)


class TestLiveAdversarialDBAndAlerts:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_direct_db_bypass_tampering_and_actor_spoof_blocked(self, db: str):
        s, policy, _ = _cfg()
        auth = AuthService(s, policy)
        sup = auth.authenticate("support_ravi", s["role_support_password"], db)
        ana = auth.authenticate("analyst_kavya", s["role_analyst_password"], db)
        aud = auth.authenticate("auditor_vikram", s["role_auditor_password"], db)

        raw_tbl = "public.cards" if db == "postgres" else "saffron_bank.cards"
        key_tbl = "_masking.hmac_key" if db == "postgres" else "saffron_masking.hmac_key"
        sec_tbl = "_saffron_sec.security_alerts" if db == "postgres" else "saffron_security.security_alerts"

        for ses in (sup, ana, aud):
            conn = open_role_connection(ses, s, read_only=False)
            try:
                with conn.cursor() as cur:
                    for sql in (
                        f"SELECT 1 FROM {raw_tbl} LIMIT 1",
                        f"SELECT * FROM {key_tbl} LIMIT 1",
                        f"DELETE FROM {sec_tbl}",
                        "CREATE TABLE qa_illegal_tbl (id INT)",
                    ):
                        with pytest.raises(Exception):
                            cur.execute(sql)
                        conn.rollback()
                    # Spoof attempt via sec_append_audit must ignore p_actor and log session_user
                    ev_id = new_id("AUDSPOOF")
                    if db == "postgres":
                        cur.execute(
                            "SELECT public.sec_append_audit(%s, now(), %s, 'SPOOF_TEST', 'HIGH', 'postgres', 'auth', 'DENIED', '{}', 'admin_anita')",
                            (ev_id, ses.role),
                        )
                    else:
                        cur.execute(
                            "CALL saffron_security.sec_append_audit(%s, UTC_TIMESTAMP(6), %s, 'SPOOF_TEST', 'HIGH', 'mysql', 'auth', 'DENIED', '{}', 'admin_anita')",
                            (ev_id, ses.role),
                        )
                    conn.commit()
            finally:
                conn.close()

        # Verify Admin sees actor == ses.username (NOT 'admin_anita')
        adm = auth.authenticate("admin_anita", s["role_admin_password"], db)
        store = auth.get_store(adm)
        spoof_events = [e for e in store.list_audit_events(event_type="SPOOF_TEST", limit=20) if e.database_id == db]
        assert spoof_events
        assert all(e.actor != "admin_anita" for e in spoof_events)

    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_failed_logins_attribution_and_alert_lifecycle(self, db: str):
        s, policy, rules = _cfg()
        auth = AuthService(s, policy)
        probe_user = f"qa_probe_{db}"
        for _ in range(3):
            with pytest.raises(AuthenticationError):
                auth.authenticate(probe_user, "definitely_wrong_pw", db)

        adm = auth.authenticate("admin_anita", s["role_admin_password"], db)
        aud = auth.authenticate("auditor_vikram", s["role_auditor_password"], db)
        adm_store = auth.get_store(adm)
        aud_store = auth.get_store(aud)

        failed = adm_store.list_audit_events(event_type="LOGIN_FAILED", limit=30)
        assert any(e.actor == probe_user and e.database_id == db for e in failed), (
            f"Expected actor={probe_user!r} on LOGIN_FAILED, saw {[e.actor for e in failed[:5]]}"
        )

        adm_alerts = SecurityAlertService(s, rules, adm_store)
        aud_alerts = SecurityAlertService(s, rules, aud_store)
        alerts, ai_res = adm_alerts.run_analysis(adm, db)
        assert ai_res.status == "DISABLED"
        target = next(
            (a for a in alerts if a.fingerprint == f"REPEATED_ACCESS_DENIALS:{db}:{probe_user}"),
            None,
        )
        assert target is not None and target.severity == "HIGH"

        # Auditor read-only verified
        listed = aud_alerts.list_alerts(aud)
        assert any(a.alert_id == target.alert_id for a in listed)
        with pytest.raises(AuthorizationError):
            aud_alerts.acknowledge_alert(aud, target.alert_id)

        ack = adm_alerts.acknowledge_alert(adm, target.alert_id)
        assert ack.status == "ACKNOWLEDGED"
        res = adm_alerts.resolve_alert(adm, target.alert_id, "Verified automated QA failed-login probe")
        assert res.status == "RESOLVED"


class TestLiveRoleCLIWorkflowsAndChecksumSafety:
    @pytest.mark.parametrize("db", ["postgres", "mysql"])
    def test_interactive_cli_flows_and_raw_checksum_invariance(self, db: str):
        s, policy, rules = _cfg()

        # 1. Admin interactive session: DB status + Exposure snapshot + Alerts + Audit logs
        adm_ui = _ScriptedUI([
            "admin_anita", s["role_admin_password"],
            "1",                 # DB connection status (both PG & MySQL)
            "6", "1", "B",       # Exposure scan + view
            "7", "1", "B",       # Alerts analysis
            "8", "",             # Audit events
            "0",                 # Logout
        ])
        adm_app = SaffronCLIApp(s, policy, rules, renderer=adm_ui)
        assert adm_app.run(initial_db=db) == 0
        assert "HMAC:" in adm_ui.output
        assert "MASKED" in adm_ui.output
        assert "DISABLED" in adm_ui.output
        for secret in _secrets(s):
            assert secret not in adm_ui.output

        # 2. Analyst interactive session: list views + safe SQL + blocked SQL + Exposure view
        ana_ui = _ScriptedUI([
            "analyst_kavya", s["role_analyst_password"],
            "1",
            "2", "SELECT customer_id, acct_type FROM accounts LIMIT 3", "5",
            "2", 'SELECT * FROM "public"."customers"', "5",
            "3",
            "4",
            "0",
        ])
        ana_app = SaffronCLIApp(s, policy, rules, renderer=ana_ui)
        assert ana_app.run(initial_db=db) == 0
        assert "Direct schema or catalog access is forbidden" in ana_ui.output
        assert "CARD_NUMBER" not in ana_ui.output or "HMAC:" in ana_ui.output

        # 3. Support interactive session: browse view + lookup customer + BG request
        conn = psycopg2.connect(host=s["pg_host"], port=s["pg_port"], dbname=s["pg_db"], user=s["pg_user"], password=s["pg_password"]) if db == "postgres" else pymysql.connect(host=s["mysql_host"], port=s["mysql_port"], database=s["mysql_db"], user="root", password=s["mysql_root_password"])
        with conn.cursor() as cur:
            cur.execute("SELECT customer_id FROM customers ORDER BY customer_id LIMIT 1")
            cid = cur.fetchone()[0]
        conn.close()

        sup_ui = _ScriptedUI([
            "support_ravi", s["role_support_password"],
            "1", cid,
            "2", "customers", "3",
            "4",
            "0",
        ])
        sup_app = SaffronCLIApp(s, policy, rules, renderer=sup_ui)
        assert sup_app.run(initial_db=db) == 0
        assert "XXXXX" in sup_ui.output

        # 4. Auditor interactive session: scan, masking, BG, exposure, alerts (read-only)
        aud_ui = _ScriptedUI([
            "auditor_vikram", s["role_auditor_password"],
            "1", "2", "3", "4", "5", "0",
        ])
        aud_app = SaffronCLIApp(s, policy, rules, renderer=aud_ui)
        assert aud_app.run(initial_db=db) == 0
        assert "Read-Only" in aud_ui.output

    def test_raw_table_checksums_match_baseline_on_both_engines(self):
        s, _, _ = _cfg()
        tables = [
            "accounts", "branches", "cards", "customers", "international_customers",
            "kyc_records", "loan_applications", "support_tickets", "transactions",
        ]
        pg = psycopg2.connect(host=s["pg_host"], port=s["pg_port"], dbname=s["pg_db"], user=s["pg_user"], password=s["pg_password"])
        try:
            pg_sums = _pg_checksum(pg, tables)
            assert all(pg_sums.get(t) for t in tables)
        finally:
            pg.close()

        my = pymysql.connect(host=s["mysql_host"], port=s["mysql_port"], database=s["mysql_db"], user="root", password=s["mysql_root_password"])
        try:
            my_sums = _mysql_checksum(my, tables)
            assert all(my_sums.get(t) for t in tables)
        finally:
            my.close()

        baseline_path = Path("/tmp/qa_baseline_checksums.json")
        if baseline_path.exists():
            baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
            assert pg_sums == baseline["postgres"]
            assert my_sums == baseline["mysql"]
