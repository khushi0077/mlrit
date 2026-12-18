"""Unit, AppTest, RBAC, Parity, and Security tests for the Streamlit Web UI."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
import streamlit as st
import yaml
from streamlit.testing.v1 import AppTest

from pii_scanner.auth import AuthService, AuthorizationError
from pii_scanner.masking.apply import _secrets
from pii_scanner.security_store import (
    AuditEventRecord,
    ExposureCardRecord,
    ExposureSnapshotRecord,
    MaskingHistoryRecord,
    MemorySecurityStore,
    ScanHistoryRecord,
    utc_now,
)
from pii_scanner.services.query_service import QueryResult
from pii_scanner.web.controller import (
    NAV_PAGE_KEY,
    PAGE_ALLOWED_ROLES,
    ROLE_PAGES,
    SESSION_TOKEN_KEY,
    ServerSessionRegistry,
    WebController,
    build_web_runtime,
    sanitize_message,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBAPP_PATH = str(REPO_ROOT / "pii_scanner" / "webapp.py")


def _policy() -> dict:
    return yaml.safe_load((REPO_ROOT / "policy.yaml").read_text(encoding="utf-8"))


def _rules() -> dict:
    return yaml.safe_load((REPO_ROOT / "rules.yaml").read_text(encoding="utf-8"))


def _settings() -> dict:
    return {
        "pg_host": "127.0.0.1",
        "pg_port": 55432,
        "pg_db": "saffron_bank",
        "pg_user": "saffron",
        "pg_password": "pg_secret_password_test_123",
        "mysql_host": "127.0.0.1",
        "mysql_port": 53306,
        "mysql_db": "saffron_bank",
        "mysql_user": "saffron",
        "mysql_password": "mysql_secret_password_test_123",
        "mysql_root_password": "mysql_root_secret_test_123",
        "batch_size": 500,
        "sample_size": 0,
        "hmac_key": "0123456789abcdef" * 4,
        "role_admin_password": "admin_web_test_password",
        "role_support_password": "support_web_test_password",
        "role_analyst_password": "analyst_web_test_password",
        "role_auditor_password": "auditor_web_test_password",
        "ai_provider": "none",
        "ai_api_base_url": "",
        "ai_api_key": "sk-test-secret-api-key-999",
        "ai_model": "",
        "ai_timeout_seconds": 5.0,
    }


def _seed_store() -> MemorySecurityStore:
    store = MemorySecurityStore()
    now = utc_now()
    store.record_scan(
        ScanHistoryRecord(
            scan_id="SCN-WEB-1",
            ts=now,
            database_id="postgres",
            triggered_by="admin_anita",
            table_count=2,
            column_count=4,
            tag_counts={"PII_HIGH": 2, "FINANCIAL_CONFIDENTIAL": 1, "NON_SENSITIVE": 1},
            columns=[
                {
                    "table": "customers",
                    "column": "customer_id",
                    "data_type": "varchar",
                    "tag": "PII_HIGH",
                    "pii_types": ["CUSTOMER_ID"],
                    "content_kind": "value",
                },
                {
                    "table": "customers",
                    "column": "mob_no",
                    "data_type": "varchar",
                    "tag": "PII_HIGH",
                    "pii_types": ["PHONE"],
                    "content_kind": "value",
                },
                {
                    "table": "customers",
                    "column": "segment",
                    "data_type": "varchar",
                    "tag": "NON_SENSITIVE",
                    "pii_types": [],
                    "content_kind": "value",
                },
                {
                    "table": "accounts",
                    "column": "curr_bal",
                    "data_type": "numeric",
                    "tag": "FINANCIAL_CONFIDENTIAL",
                    "pii_types": ["BALANCE"],
                    "content_kind": "value",
                },
            ],
        )
    )
    store.record_masking_run(
        MaskingHistoryRecord(
            run_id="MSK-WEB-1",
            ts=now,
            database_id="postgres",
            operation="AUDIT",
            actor="admin_anita",
            checksum_verified=True,
            residual_count=0,
            status="SUCCESS",
            summary={},
        )
    )
    store.save_exposure_snapshot(
        ExposureSnapshotRecord(
            snapshot_id="EXP-WEB-1",
            ts=now,
            database_id="postgres",
            triggered_by="admin_anita",
            unique_cards_count=2,
            total_occurrences=5,
            multi_location_cards_count=1,
            location_counts={"cards.CARD_NO": 2, "transactions.ref_no": 3},
            protection_status={
                "overall": "MASKED",
                "locations": {
                    "cards.CARD_NO": {"status": "MASKED", "roles": {"Support": "MASKED", "Analyst": "MASKED", "Auditor": "MASKED"}},
                    "transactions.ref_no": {"status": "MASKED", "roles": {"Support": "MASKED", "Analyst": "MASKED", "Auditor": "MASKED"}},
                },
            },
            cards=[
                ExposureCardRecord(
                    card_hmac="8f2a" + "0" * 56 + "c913",
                    locations={"cards.CARD_NO": 1, "transactions.ref_no": 3},
                    total_occurrences=4,
                    protection_status="MASKED",
                )
            ],
        )
    )
    return store


def _make_runtime(store: MemorySecurityStore | None = None):
    st_store = store or _seed_store()
    s = _settings()
    pol = _policy()
    rul = _rules()
    creds = {
        "admin_anita": ("Admin", s["role_admin_password"]),
        "support_ravi": ("Support", s["role_support_password"]),
        "analyst_kavya": ("Analyst", s["role_analyst_password"]),
        "auditor_vikram": ("Auditor", s["role_auditor_password"]),
    }

    auth = AuthService(s, pol, offline_store=st_store)
    orig_auth = auth.authenticate

    def fake_auth(username: str, password: str, db_backend: str, **_kw):
        return orig_auth(
            username,
            password,
            db_backend,
            _verifier=lambda u, p, d: (creds[u][0], "test_verifier") if (u in creds and creds[u][1] == p) else None,
        )

    auth.authenticate = fake_auth  # type: ignore[method-assign]
    rt = build_web_runtime(
        settings=s,
        policy=pol,
        rules=rul,
        auth_service=auth,
        offline_store=st_store,
        registry=ServerSessionRegistry(),
    )
    return rt, st_store


def _all_rendered_text(at: AppTest) -> str:
    parts: list[str] = []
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
        at.sidebar.title,
        at.sidebar.caption,
        at.sidebar.markdown,
    ):
        for item in coll:
            parts.append(str(getattr(item, "value", "")))
    for met in at.metric:
        parts.append(f"{met.label}:{met.value}")
    for df in at.dataframe:
        parts.append(df.value.to_string())
    return "\n".join(parts)


def _login_via_apptest(at: AppTest, username: str, password: str, db: str = "postgres") -> AppTest:
    at.selectbox(key="saffron_login_db").select(db)
    at.text_input(key="saffron_login_user").set_value(username)
    at.text_input(key="saffron_login_pw").set_value(password)
    at.button[0].click()
    return at.run(timeout=10)


@pytest.fixture(autouse=True)
def _reset_st_cache():
    st.cache_resource.clear()
    yield
    st.cache_resource.clear()


class TestStreamlitConfigAndSanitization:
    def test_streamlit_config_binds_localhost_only(self):
        cfg = tomllib.loads((REPO_ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8"))
        assert cfg["server"]["address"] == "127.0.0.1"
        assert cfg["server"]["port"] == 8501
        assert cfg["server"]["headless"] is True
        assert cfg["browser"]["gatherUsageStats"] is False

    def test_sanitize_message_strips_secrets_and_connection_passwords(self):
        s = _settings()
        msg = (
            f"connect failed password={s['pg_password']} hmac={s['hmac_key']} "
            f"api={s['ai_api_key']}"
        )
        safe = sanitize_message(msg, s)
        for sec in _secrets(s):
            assert sec not in safe


class TestWebAuthenticationAndSessionSecurity:
    @pytest.mark.parametrize(
        ("username", "pw_key", "expected_role", "expected_header"),
        [
            ("admin_anita", "role_admin_password", "Admin", "Admin Control Center"),
            ("analyst_kavya", "role_analyst_password", "Analyst", "Analyst Workspace"),
            ("support_ravi", "role_support_password", "Support", "Support Operations"),
            ("auditor_vikram", "role_auditor_password", "Auditor", "Auditor Compliance Portal"),
        ],
    )
    def test_valid_logins_render_role_dashboards_and_store_no_secrets(
        self, monkeypatch, username: str, pw_key: str, expected_role: str, expected_header: str
    ):
        rt, _ = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(at, username, rt.settings[pw_key], "postgres")

        rendered = _all_rendered_text(at)
        assert expected_header in rendered
        assert f"`{expected_role}`" in rendered
        assert f"`{username}`" in rendered
        # Passwords & cryptographic keys must NEVER persist in session_state or DOM
        assert "saffron_login_pw" not in at.session_state
        state_dump = str({k: at.session_state[k] for k in at.session_state})
        for secret in _secrets(rt.settings):
            assert secret not in state_dump
            assert secret not in rendered
        assert rt.settings[pw_key] not in state_dump
        assert rt.settings[pw_key] not in rendered

    def test_invalid_login_fails_clears_pw_and_audits(self, monkeypatch):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(at, "analyst_kavya", "definitely_wrong_pw", "postgres")

        assert SESSION_TOKEN_KEY not in at.session_state
        assert not at.session_state.get("saffron_login_pw")
        rendered = _all_rendered_text(at)
        assert "Invalid username or password" in rendered
        assert "definitely_wrong_pw" not in rendered
        assert len(store.list_audit_events(event_type="LOGIN_FAILED")) == 1

    def test_logout_clears_session_state_and_revokes_server_token(self, monkeypatch):
        rt, _ = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(at, "support_ravi", rt.settings["role_support_password"], "postgres")
        token_before = at.session_state[SESSION_TOKEN_KEY]
        server_session = rt.registry.resolve(token_before)
        assert server_session is not None and server_session.is_verified

        # Populate synthetic user state to verify logout clears all previous data
        at.session_state["saffron_support_lookup_cid"] = "CIF-999"
        at.sidebar.button(key="saffron_logout_btn").click().run(timeout=10)

        assert SESSION_TOKEN_KEY not in at.session_state
        assert "saffron_support_lookup_cid" not in at.session_state
        assert rt.registry.resolve(token_before) is None
        assert server_session.is_verified is False
        assert "Target Database Backend" in str([sb.label for sb in at.selectbox])

    def test_forged_token_and_cross_session_isolation(self, monkeypatch):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        # Tab A: Support logs in and caches a customer case lookup in Tab A state
        tab_a = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(tab_a, "support_ravi", rt.settings["role_support_password"], "postgres")
        tab_a.session_state["saffron_support_lookup_cid"] = "CIF-PRIVATE-TAB-A"
        assert SESSION_TOKEN_KEY in tab_a.session_state

        # Tab B: Separate client state hitting same runtime cannot see Tab A session or data
        tab_b = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        assert SESSION_TOKEN_KEY not in tab_b.session_state
        assert "saffron_support_lookup_cid" not in tab_b.session_state

        # Forged token injection in Tab B falls back cleanly to Login screen
        tab_b.session_state[SESSION_TOKEN_KEY] = "forged-session-token-admin"
        tab_b.run(timeout=10)
        assert SESSION_TOKEN_KEY not in tab_b.session_state
        assert "Target Database Backend" in str([sb.label for sb in tab_b.selectbox])

        # Analyst logs into Tab B cleanly without inheriting Tab A's Support state
        _login_via_apptest(tab_b, "analyst_kavya", rt.settings["role_analyst_password"], "postgres")
        assert "Analyst Workspace" in _all_rendered_text(tab_b)
        assert "CIF-PRIVATE-TAB-A" not in _all_rendered_text(tab_b)


class TestAuthorizationAndRoleSpoofing:
    def test_role_spoof_query_param_and_page_tampering_denied(self, monkeypatch):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(at, "analyst_kavya", rt.settings["role_analyst_password"], "postgres")

        # Attempt to escalate via query_params or arbitrary session keys + page tamper
        at.query_params["role"] = "Admin"
        at.session_state["role"] = "Admin"
        at.session_state[NAV_PAGE_KEY] = "AI Security Alert Center"
        at.run(timeout=10)

        rendered = _all_rendered_text(at)
        assert "Access denied for role 'Analyst'" in rendered
        assert "Run Security Analysis Engine" not in rendered
        denied = store.list_audit_events(event_type="AUTHZ_DENIED")
        assert any(e.actor == "analyst_kavya" and e.resource == "web_page:AI Security Alert Center" for e in denied)

    def test_shared_card_exposure_map_page_allows_admin_and_analyst_only(self, monkeypatch):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)
        ctrl = WebController(rt)
        sessions = {
            role: ctrl.login(uname, rt.settings[f"role_{role.lower()}_password"], "postgres", {})
            for role, uname in [
                ("Admin", "admin_anita"),
                ("Analyst", "analyst_kavya"),
                ("Support", "support_ravi"),
                ("Auditor", "auditor_vikram"),
            ]
        }

        assert PAGE_ALLOWED_ROLES["Card Exposure Map"] == frozenset({"Admin", "Analyst"})

        # Admin and Analyst can both resolve and render "Card Exposure Map"
        assert ctrl.resolve_active_page(sessions["Admin"], "Card Exposure Map") == "Card Exposure Map"
        assert ctrl.resolve_active_page(sessions["Analyst"], "Card Exposure Map") == "Card Exposure Map"

        # Support and Auditor must remain denied from "Card Exposure Map"
        for denied_role in ("Support", "Auditor"):
            with pytest.raises(AuthorizationError):
                ctrl.resolve_active_page(sessions[denied_role], "Card Exposure Map")

        # All other declared page-role permissions remain strictly enforced
        for role, pages in ROLE_PAGES.items():
            for page in pages:
                assert ctrl.resolve_active_page(sessions[role], page) == page
                for other_role, other_ses in sessions.items():
                    if page not in ROLE_PAGES[other_role]:
                        with pytest.raises(AuthorizationError):
                            ctrl.resolve_active_page(other_ses, page)

        # Verify Admin renders Card Exposure Map cleanly via AppTest
        adm_at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(adm_at, "admin_anita", rt.settings["role_admin_password"], "postgres")
        adm_at.sidebar.radio(key="saffron_nav_radio").set_value("Card Exposure Map").run(timeout=10)
        assert not adm_at.exception
        rendered = _all_rendered_text(adm_at)
        assert "Admin Control Center — Card Exposure Map" in rendered
        assert "HMAC: 8f2a...c913" in rendered

    def test_controller_denies_all_cross_role_and_auditor_write_calls(self):
        rt, store = _make_runtime()
        ctrl = WebController(rt)
        sessions = {
            role: ctrl.login(uname, rt.settings[f"role_{role.lower()}_password"], "postgres", {})
            for role, uname in [
                ("Admin", "admin_anita"),
                ("Analyst", "analyst_kavya"),
                ("Support", "support_ravi"),
                ("Auditor", "auditor_vikram"),
            ]
        }

        # Analyst cannot call Admin or Support functions
        for fn in (
            lambda: ctrl.run_pii_scan(sessions["Analyst"], "postgres"),
            lambda: ctrl.apply_masking(sessions["Analyst"], "postgres", dry_run=True),
            lambda: ctrl.remove_masking(sessions["Analyst"], "postgres"),
            lambda: ctrl.list_audit_logs(sessions["Analyst"]),
            lambda: ctrl.lookup_support_customer(sessions["Analyst"], "CIF-1"),
            lambda: ctrl.submit_break_glass_request(sessions["Analyst"], "postgres", "customers", "mob_no", "Invalid role reason"),
        ):
            with pytest.raises(AuthorizationError):
                fn()

        # Support cannot call Analyst SQL, Exposure Map, or Admin operations
        for fn in (
            lambda: ctrl.execute_analyst_sql(sessions["Support"], "SELECT 1"),
            lambda: ctrl.get_exposure_view(sessions["Support"]),
            lambda: ctrl.approve_break_glass_request(sessions["Support"], "BGR-1", 10),
            lambda: ctrl.run_security_analysis(sessions["Support"], "postgres"),
        ):
            with pytest.raises(AuthorizationError):
                fn()

        # Auditor cannot execute ANY mutation or SQL query
        for fn in (
            lambda: ctrl.run_pii_scan(sessions["Auditor"], "postgres"),
            lambda: ctrl.update_pii_type_policy(sessions["Auditor"], pii_type="PHONE", role_name="Support", action="REVEAL"),
            lambda: ctrl.apply_masking(sessions["Auditor"], "postgres", dry_run=True),
            lambda: ctrl.remove_masking(sessions["Auditor"], "postgres"),
            lambda: ctrl.verify_integrity(sessions["Auditor"], "postgres"),
            lambda: ctrl.submit_break_glass_request(sessions["Auditor"], "postgres", "customers", "mob_no", "Auditor cannot request"),
            lambda: ctrl.approve_break_glass_request(sessions["Auditor"], "BGR-1", 10),
            lambda: ctrl.reject_break_glass_request(sessions["Auditor"], "BGR-1", reason="no"),
            lambda: ctrl.revoke_break_glass_grant(sessions["Auditor"], "BGG-1"),
            lambda: ctrl.scan_exposure(sessions["Auditor"], "postgres"),
            lambda: ctrl.run_security_analysis(sessions["Auditor"], "postgres"),
            lambda: ctrl.acknowledge_alert(sessions["Auditor"], "ALT-1"),
            lambda: ctrl.resolve_alert(sessions["Auditor"], "ALT-1", "resolved"),
            lambda: ctrl.execute_analyst_sql(sessions["Auditor"], "SELECT 1"),
        ):
            with pytest.raises(AuthorizationError):
                fn()


class TestWebFunctionalParityWithCLI:
    def test_analyst_sql_execution_and_write_denial_parity(self, monkeypatch):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        class _FakeCur:
            description = [("customer_id",), ("acct_type",)]
            def execute(self, sql, params=None):
                self.sql = sql
            def fetchmany(self, n):
                return [("HASH_ABC123", "SAVINGS"), ("HASH_DEF456", "CURRENT")]
            def __enter__(self):
                return self
            def __exit__(self, *a):
                pass

        class _FakeConn:
            def cursor(self):
                return _FakeCur()
            def close(self):
                pass

        monkeypatch.setattr("pii_scanner.services.query_service.open_role_connection", lambda *a, **k: _FakeConn())

        at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(at, "analyst_kavya", rt.settings["role_analyst_password"], "postgres")
        at.sidebar.radio(key="saffron_nav_radio").set_value("Masked SQL Query").run(timeout=10)

        # Safe masked SELECT succeeds
        at.text_area(key="analyst_sql_input").set_value("SELECT customer_id, acct_type FROM accounts LIMIT 5")
        at.button[0].click()
        at.run(timeout=10)
        rendered = _all_rendered_text(at)
        assert "HASH_ABC123" in rendered

        # Forbidden write / raw table access blocked identically to CLI and audited
        for bad_sql in (
            "DROP TABLE customers",
            "INSERT INTO customers VALUES ('x')",
            "SELECT * FROM public.customers",
            "SELECT * FROM accounts; DELETE FROM accounts",
        ):
            at.text_area(key="analyst_sql_input").set_value(bad_sql)
            at.button[0].click()
            at.run(timeout=10)
            assert at.error, f"Expected UI error for blocked SQL: {bad_sql}"
        attempts = store.list_audit_events(event_type="SUSPICIOUS_SQL_ATTEMPT")
        assert len(attempts) == 4

        # Analyst Exposure Map hides Admin raw HMAC internals
        at.sidebar.radio(key="saffron_nav_radio").set_value("Card Exposure Map").run(timeout=10)
        exp_text = _all_rendered_text(at)
        assert "HMAC: 8f2a...c913" in exp_text
        assert "MASKED" in exp_text

    def test_support_lookup_break_glass_request_and_admin_approval_parity(self, monkeypatch):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        # Mock QueryService DB calls to return masked rows + Break-Glass flag parity
        def fake_lookup(self, session, cid):
            return {
                "customers": QueryResult(
                    columns=["customer_id", "mob_no", "emailid"],
                    rows=[(cid, "+91-XXXXX-5380", "****@example.com")],
                    truncated=False,
                    duration_ms=2.5,
                    active_break_glass_columns=[],
                )
            }

        monkeypatch.setattr("pii_scanner.services.query_service.QueryService.lookup_support_customer", fake_lookup)

        # Support logs in -> Customer lookup + Break-Glass submission via Streamlit
        sup_at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(sup_at, "support_ravi", rt.settings["role_support_password"], "postgres")

        sup_at.sidebar.radio(key="saffron_nav_radio").set_value("Customer Case Lookup").run(timeout=10)
        sup_at.text_input(key="support_cid_input").set_value("CIF-100001")
        sup_at.button[0].click()
        sup_at.run(timeout=10)
        assert "+91-XXXXX-5380" in _all_rendered_text(sup_at)

        sup_at.sidebar.radio(key="saffron_nav_radio").set_value("Request Break-Glass Access").run(timeout=10)
        sup_at.text_area(key="support_bg_just").set_value("Customer dispute verification TKT-404")
        sup_at.checkbox[0].check()
        sup_at.button[0].click()
        sup_at.run(timeout=10)
        assert "Submitted! Request ID: BGR-" in _all_rendered_text(sup_at)

        # Verify Admin approves via Break-Glass Governance UI while Support sees grant
        reqs = store.list_break_glass_requests(status="PENDING")
        assert len(reqs) == 1

        adm_at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(adm_at, "admin_anita", rt.settings["role_admin_password"], "postgres")
        adm_at.sidebar.radio(key="saffron_nav_radio").set_value("Break-Glass Governance").run(timeout=10)
        adm_at.checkbox[0].check()
        adm_at.button[0].click()
        adm_at.run(timeout=10)
        assert "Approved! Grant ID: BGG-" in _all_rendered_text(adm_at)
        assert len(store.list_break_glass_grants(status="ACTIVE")) == 1

        # Auditor sees read-only scan history, exposure, alerts & BG without write controls
        aud_at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(aud_at, "auditor_vikram", rt.settings["role_auditor_password"], "postgres")
        assert "SCN-WEB-1" in _all_rendered_text(aud_at)
        aud_at.sidebar.radio(key="saffron_nav_radio").set_value("Break-Glass History").run(timeout=10)
        assert "BGG-" in _all_rendered_text(aud_at)

    def test_admin_alerts_lifecycle_dry_run_apply_and_auditor_read_only_surface(self, monkeypatch, tmp_path):
        rt, store = _make_runtime()
        monkeypatch.setattr("pii_scanner.web.controller.build_web_runtime", lambda: rt)

        # Seed suspicious SQL event so deterministic rules generate an alert
        store.append_audit_event(
            AuditEventRecord(
                event_id="AUD-SQL-99",
                ts=utc_now(),
                actor="analyst_kavya",
                actor_role="Analyst",
                event_type="SUSPICIOUS_SQL_ATTEMPT",
                severity="HIGH",
                database_id="postgres",
                resource="role_analyst",
                outcome="DENIED",
                details={"reason": "blocked raw table"},
            )
        )

        # Stub apply_postgres to avoid needing a live DB for dry-run parity test
        from pii_scanner.masking.apply import ApplySummary

        def fake_apply_pg(settings, policy, cat, dry_run=False):
            print("[DRY-RUN PG] CREATE VIEW role_support.customers AS ...")
            return ApplySummary(
                database="postgres",
                dry_run=dry_run,
                statements_executed=0,
                statements_total=12,
                roles_configured=["Admin", "Support", "Analyst", "Auditor"],
                tables_masked=1,
                checksums_verified=False,
                duration_seconds=0.05,
            )

        monkeypatch.setattr("pii_scanner.services.admin_service.apply_postgres", fake_apply_pg)
        cat_file = tmp_path / "catalog_postgres.yaml"
        cat_file.write_text("- table: customers\n  column: mob_no\n  data_type: varchar\n  tag: PII_HIGH\n  pii_types: [PHONE]\n  content_kind: value\n")
        orig_cwd_apply = rt.policy

        # Admin logs in -> AI Security Alert Center -> Run analysis -> verify DISABLED banner + alerts
        adm_at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(adm_at, "admin_anita", rt.settings["role_admin_password"], "postgres")
        adm_at.sidebar.radio(key="saffron_nav_radio").set_value("AI Security Alert Center").run(timeout=10)
        adm_at.button[0].click()
        adm_at.run(timeout=10)
        alert_txt = _all_rendered_text(adm_at)
        assert "DISABLED" in alert_txt
        assert "ALT-" in alert_txt

        # Verify controller dry_run captures redacted SQL preview and exposes zero secrets
        adm_ses = WebController(rt).login("admin_anita", rt.settings["role_admin_password"], "postgres", {})
        monkeypatch.chdir(tmp_path)
        summary, preview = WebController(rt).apply_masking(adm_ses, "postgres", dry_run=True)
        assert summary.dry_run is True and summary.statements_total == 12
        assert "[DRY-RUN PG]" in preview
        for sec in _secrets(rt.settings):
            assert sec not in preview

        # Auditor Alerts & Audit Logs page has zero mutating buttons
        aud_at = AppTest.from_file(WEBAPP_PATH).run(timeout=10)
        _login_via_apptest(aud_at, "auditor_vikram", rt.settings["role_auditor_password"], "postgres")
        aud_at.sidebar.radio(key="saffron_nav_radio").set_value("Alerts & Audit Logs").run(timeout=10)
        aud_txt = _all_rendered_text(aud_at)
        assert "AUD-SQL-99" in aud_txt or "SUSPICIOUS_SQL_ATTEMPT" in aud_txt
        assert [b.label for b in aud_at.button] == ["Logout"]
        assert list(aud_at.main.button) == []

        # Controller prevents self-approval even by an Admin user
        req = store.create_break_glass_request(
            request_id="BGR-SELF-1",
            requesting_user="admin_anita",
            database_id="postgres",
            table_name="customers",
            column_name="mob_no",
            justification="Self approval test justification",
        )
        with pytest.raises(PermissionError):
            WebController(rt).approve_break_glass_request(adm_ses, req.request_id, 10)
