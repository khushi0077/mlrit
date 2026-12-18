"""Phase B unit tests: authentication, backend RBAC, and SQLGuard (no live DB)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from pii_scanner import config
from pii_scanner.auth import AuthService, AuthenticationError, AuthorizationError, require_roles
from pii_scanner.security_store import MemorySecurityStore
from pii_scanner.services.admin_service import AdminService
from pii_scanner.services.query_service import QueryService, SQLGuard, SQLValidationError


def _policy() -> dict:
    return yaml.safe_load((Path(__file__).parent.parent / "policy.yaml").read_text())


def _rules() -> dict:
    return yaml.safe_load((Path(__file__).parent.parent / "rules.yaml").read_text())


def _settings() -> dict:
    return {
        "pg_host": "127.0.0.1", "pg_port": 55432, "pg_db": "saffron_bank",
        "pg_user": "saffron", "pg_password": "saffron_local_only",
        "mysql_host": "127.0.0.1", "mysql_port": 53306, "mysql_db": "saffron_bank",
        "mysql_user": "saffron", "mysql_password": "saffron_local_only",
        "mysql_root_password": "root_local_only",
        "batch_size": 500, "sample_size": 0, "hmac_key": "00" * 32,
        "role_admin_password": "admin_password",
        "role_support_password": "support_password",
        "role_analyst_password": "analyst_password",
        "role_auditor_password": "auditor_password",
    }


def _auth_sessions(store: MemorySecurityStore):
    auth = AuthService(_settings(), _policy(), offline_store=store)
    role_map = {
        "admin_anita": ("Admin", "admin_password"),
        "support_ravi": ("Support", "support_password"),
        "analyst_kavya": ("Analyst", "analyst_password"),
        "auditor_vikram": ("Auditor", "auditor_password"),
    }

    def verifier(u, p, db):
        entry = role_map.get(u)
        if entry and entry[1] == p:
            return entry[0], "test_verifier"
        return None

    return {
        "Admin": auth.authenticate("admin_anita", "admin_password", "postgres", _verifier=verifier),
        "Support": auth.authenticate("support_ravi", "support_password", "postgres", _verifier=verifier),
        "Analyst": auth.authenticate("analyst_kavya", "analyst_password", "postgres", _verifier=verifier),
        "Auditor": auth.authenticate("auditor_vikram", "auditor_password", "postgres", _verifier=verifier),
    }, auth, verifier


class TestAuthentication:
    def test_all_four_roles_authenticate_and_audit(self):
        store = MemorySecurityStore()
        sessions, _, _ = _auth_sessions(store)
        assert sessions["Admin"].role == "Admin"
        assert sessions["Support"].role == "Support"
        assert sessions["Analyst"].role == "Analyst"
        assert sessions["Auditor"].role == "Auditor"
        events = store.list_audit_events(event_type="LOGIN_SUCCESS")
        assert len(events) == 4

    def test_bad_password_fails_and_audits_login_failed(self):
        store = MemorySecurityStore()
        _, auth, verifier = _auth_sessions(store)
        with pytest.raises(AuthenticationError):
            auth.authenticate("admin_anita", "wrong_pass", "postgres", _verifier=verifier)
        failed = store.list_audit_events(event_type="LOGIN_FAILED")
        assert len(failed) == 1
        assert failed[0].actor == "admin_anita"

    def test_pre_apply_bootstrap_rejects_restricted_roles(self):
        store = MemorySecurityStore()
        auth = AuthService(_settings(), _policy(), offline_store=store)
        auth._check_roles_provisioned = lambda db, by_db: False  # type: ignore[method-assign]
        admin_ses = auth.authenticate("admin_anita", "admin_password", "postgres")
        assert admin_ses.role == "Admin"
        assert admin_ses.auth_source == "bootstrap_admin"
        for user, pw in [("support_ravi", "support_password"), ("auditor_vikram", "auditor_password")]:
            with pytest.raises(AuthenticationError):
                auth.authenticate(user, pw, "postgres")


class TestBackendRBAC:
    def test_unauthenticated_rejected(self):
        store = MemorySecurityStore()
        with pytest.raises(AuthorizationError):
            require_roles(None, {"Admin"}, store=store, resource="apply")
        assert store.list_audit_events(event_type="AUTHZ_DENIED")[0].actor == "anonymous"

    def test_auditor_is_strictly_read_only(self):
        store = MemorySecurityStore()
        sessions, _, _ = _auth_sessions(store)
        auditor = sessions["Auditor"]
        svc = AdminService(_settings(), _policy(), _rules(), store)

        # Read-only oversight works
        assert svc.get_policy_overview(auditor)["roles"]
        assert svc.get_scan_history(auditor) == []
        assert svc.get_masking_history(auditor) == []

        # Any mutating/apply/scan operation is denied at backend
        for fn in (
            lambda: svc.run_pii_scan(auditor, "postgres"),
            lambda: svc.apply_masking(auditor, "postgres"),
            lambda: svc.remove_masking(auditor, "postgres"),
            lambda: svc.verify_integrity(auditor, "postgres"),
            lambda: svc.update_pii_type_policy(
                auditor, pii_type="PHONE", role_name="Support", action="REVEAL"
            ),
        ):
            with pytest.raises(AuthorizationError):
                fn()

        denied = store.list_audit_events(event_type="AUTHZ_DENIED")
        assert len(denied) == 5

    def test_support_and_analyst_blocked_from_admin_and_each_other(self):
        store = MemorySecurityStore()
        sessions, _, _ = _auth_sessions(store)
        admin_svc = AdminService(_settings(), _policy(), _rules(), store)
        query_svc = QueryService(_settings(), _policy(), store)

        for role_name in ("Support", "Analyst"):
            with pytest.raises(AuthorizationError):
                admin_svc.get_policy_overview(sessions[role_name])
            with pytest.raises(AuthorizationError):
                admin_svc.list_audit_logs(sessions[role_name])

        with pytest.raises(AuthorizationError):
            query_svc.execute_analyst_sql(sessions["Support"], "SELECT 1")
        with pytest.raises(AuthorizationError):
            query_svc.lookup_support_customer(sessions["Analyst"], "CIF-123")


class TestSQLGuardAndQueryService:
    @pytest.mark.parametrize(
        "bad_sql",
        [
            "",
            "DROP TABLE customers",
            "UPDATE customers SET mob_no = '0'",
            "SELECT * FROM public.customers",
            "SELECT * FROM saffron_bank.cards",
            "SELECT * FROM _masking.hmac_key",
            "SELECT * FROM saffron_masking.hmac_key",
            "SELECT * FROM role_admin.customers",
            "SELECT * FROM pg_roles",
            "SELECT * FROM customers; DROP TABLE customers",
            "SELECT * FROM customers -- comment",
            "SELECT * FROM customers INTO OUTFILE '/tmp/x'",
        ],
    )
    def test_sql_guard_blocks_bypass_and_mutations(self, bad_sql):
        with pytest.raises(SQLValidationError):
            SQLGuard.validate_analyst_sql(bad_sql)

    def test_sql_guard_allows_safe_select_and_cte(self):
        q1 = SQLGuard.validate_analyst_sql(
            "SELECT customer_id, COUNT(*) FROM accounts GROUP BY customer_id LIMIT 10;"
        )
        assert q1.startswith("SELECT")
        q2 = SQLGuard.validate_analyst_sql(
            "WITH a AS (SELECT customer_id FROM accounts) SELECT * FROM a LIMIT 5"
        )
        assert q2.startswith("WITH")

    def test_analyst_query_service_audits_bypass_and_success(self):
        store = MemorySecurityStore()
        sessions, _, _ = _auth_sessions(store)
        analyst = sessions["Analyst"]

        fake_conn = MagicMock()
        cur = fake_conn.cursor.return_value.__enter__.return_value
        cur.description = [("customer_id",), ("cnt",)]
        cur.fetchmany.return_value = [("abc123", 4)]

        qsvc = QueryService(
            _settings(), _policy(), store,
            conn_provider=lambda ses, schema_only=False: fake_conn,
        )

        with pytest.raises(SQLValidationError):
            qsvc.execute_analyst_sql(analyst, "SELECT * FROM public.customers")
        assert store.list_audit_events(event_type="SUSPICIOUS_SQL_ATTEMPT")

        res = qsvc.execute_analyst_sql(analyst, "SELECT customer_id, COUNT(*) AS cnt FROM accounts")
        assert res.columns == ["customer_id", "cnt"]
        assert res.rows == [("abc123", 4)]
        assert store.list_audit_events(event_type="QUERY_EXECUTED")
        assert len(qsvc.get_own_audit_trail(analyst)) == 3  # LOGIN + SUSPICIOUS + EXECUTED
