"""Phase C unit tests: Break-Glass DDL generation and service lifecycle (no live DB)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from pii_scanner.auth import AuthService, AuthorizationError
from pii_scanner.masking.generators.base import CatalogEntry
from pii_scanner.masking.generators.mysql import MySQLSQLGenerator
from pii_scanner.masking.generators.postgres import PostgresSQLGenerator
from pii_scanner.masking.policy import PolicyResolver
from pii_scanner.security_store import MemorySecurityStore, ScanHistoryRecord, new_id, utc_now
from pii_scanner.services.break_glass_service import BreakGlassError, BreakGlassService


def _policy() -> dict:
    return yaml.safe_load((Path(__file__).parent.parent / "policy.yaml").read_text())


def _settings() -> dict:
    return {
        "pg_host": "127.0.0.1", "pg_port": 55432, "pg_db": "saffron_bank",
        "pg_user": "saffron", "pg_password": "saffron_local_only",
        "mysql_host": "127.0.0.1", "mysql_port": 53306, "mysql_db": "saffron_bank",
        "mysql_user": "saffron", "mysql_password": "saffron_local_only",
        "mysql_root_password": "root_local_only",
        "hmac_key": "00" * 32,
        "role_admin_password": "admin_password",
        "role_support_password": "support_password",
        "role_analyst_password": "analyst_password",
        "role_auditor_password": "auditor_password",
    }


def _seed_store_with_scan() -> MemorySecurityStore:
    store = MemorySecurityStore()
    store.record_scan(
        ScanHistoryRecord(
            scan_id=new_id("SCN"),
            ts=utc_now(),
            database_id="postgres",
            triggered_by="admin_anita",
            table_count=2,
            column_count=4,
            tag_counts={"PII_HIGH": 2, "FINANCIAL_CONFIDENTIAL": 1, "NON_SENSITIVE": 1},
            columns=[
                {"table": "customers", "column": "customer_id", "data_type": "varchar", "tag": "PII_HIGH", "pii_types": ["CUSTOMER_ID"], "content_kind": "value"},
                {"table": "customers", "column": "mob_no", "data_type": "varchar", "tag": "PII_HIGH", "pii_types": ["PHONE"], "content_kind": "value"},
                {"table": "customers", "column": "emailid", "data_type": "varchar", "tag": "PII_HIGH", "pii_types": ["EMAIL"], "content_kind": "value"},
                {"table": "accounts", "column": "curr_bal", "data_type": "numeric", "tag": "FINANCIAL_CONFIDENTIAL", "pii_types": ["BALANCE"], "content_kind": "value"},
                {"table": "accounts", "column": "acct_status", "data_type": "varchar", "tag": "NON_SENSITIVE", "pii_types": [], "content_kind": "value"},
            ],
        )
    )
    return store


def _sessions(store: MemorySecurityStore):
    auth = AuthService(_settings(), _policy(), offline_store=store)
    creds = {
        "admin_anita": "Admin",
        "support_ravi": "Support",
        "support_neha": "Support",
        "analyst_kavya": "Analyst",
        "auditor_vikram": "Auditor",
    }
    return {
        u: auth.authenticate(u, "pw", "postgres", _verifier=lambda un, pw, db: (creds[un], "test"))
        for u in creds
    }


class TestBreakGlassDDLGeneration:
    def test_postgres_views_embed_db_break_glass_check_only_for_masked_support_cols(self):
        resolver = PolicyResolver(_policy())
        catalog = [
            CatalogEntry("customers", "customer_id", "varchar", "PII_HIGH", ["CUSTOMER_ID"], "value"),
            CatalogEntry("customers", "mob_no", "varchar", "PII_HIGH", ["PHONE"], "value"),
            CatalogEntry("accounts", "curr_bal", "numeric", "FINANCIAL_CONFIDENTIAL", ["BALANCE"], "value"),
        ]
        gen = PostgresSQLGenerator("saffron_bank", catalog, resolver, "00" * 32, _settings())
        support_views = "\n".join(gen.generate_views("Support"))
        analyst_views = "\n".join(gen.generate_views("Analyst"))
        setup_sql = "\n".join(gen.setup_key_store() + gen.grant_permissions("Support") + gen.grant_permissions("Admin"))

        assert "public.bg_view_active('customers','mob_no')" in support_views
        assert "public.bg_view_active('accounts','curr_bal')" in support_views
        # customer_id is REVEAL for Support, so no break-glass wrapper needed
        assert "public.bg_view_active('customers','customer_id')" not in support_views
        # Analyst views must NEVER call break-glass
        assert "bg_view_active" not in analyst_views
        # Role-restricted procedure grants
        assert "GRANT EXECUTE ON FUNCTION public.bg_submit_request" in setup_sql
        assert "GRANT EXECUTE ON FUNCTION public.bg_decide_request" in setup_sql
        assert "chk_bg_grant_no_self" in setup_sql

    def test_mysql_views_embed_db_break_glass_check_and_session_user(self):
        resolver = PolicyResolver(_policy())
        catalog = [
            CatalogEntry("customers", "customer_id", "varchar", "PII_HIGH", ["CUSTOMER_ID"], "value"),
            CatalogEntry("customers", "mob_no", "varchar", "PII_HIGH", ["PHONE"], "value"),
            CatalogEntry("accounts", "curr_bal", "decimal", "FINANCIAL_CONFIDENTIAL", ["BALANCE"], "value"),
        ]
        gen = MySQLSQLGenerator("saffron_bank", catalog, resolver, "00" * 32, _settings())
        support_views = "\n".join(gen.generate_views("Support"))
        analyst_views = "\n".join(gen.generate_views("Analyst"))
        setup_sql = "\n".join(gen.setup_key_store() + gen.grant_permissions("Support") + gen.grant_permissions("Admin"))

        assert "saffron_masking.is_break_glass_active('customers','mob_no') = 1" in support_views
        assert "CAST(`curr_bal` AS CHAR)" in support_views
        assert "is_break_glass_active('customers','customer_id')" not in support_views
        assert "is_break_glass_active" not in analyst_views
        assert "SUBSTRING_INDEX(SESSION_USER(), '@', 1)" in setup_sql
        assert "GRANT EXECUTE ON PROCEDURE saffron_masking.bg_submit_request" in setup_sql
        assert "GRANT EXECUTE ON PROCEDURE saffron_masking.bg_decide_request" in setup_sql


class TestBreakGlassServiceLifecycle:
    def test_eligible_fields_exclude_revealed_columns_and_wildcards(self):
        store = _seed_store_with_scan()
        ses = _sessions(store)
        svc = BreakGlassService(_settings(), _policy(), store)

        eligible = svc.list_eligible_fields(ses["support_ravi"], "postgres")
        cust_cols = {c["column"] for c in eligible["customers"]}
        assert "mob_no" in cust_cols
        assert "emailid" in cust_cols
        assert "customer_id" not in cust_cols  # already REVEAL for Support
        assert "acct_status" not in {c["column"] for c in eligible["accounts"]}

        with pytest.raises(BreakGlassError):
            svc.submit_request(
                ses["support_ravi"], "postgres", "customers", "*",
                "Need full raw table access for testing",
            )
        with pytest.raises(BreakGlassError):
            svc.submit_request(
                ses["support_ravi"], "postgres", "customers", "customer_id",
                "Already revealed column should fail",
            )

    def test_mandatory_justification_and_self_approval_block(self):
        store = _seed_store_with_scan()
        ses = _sessions(store)
        svc = BreakGlassService(_settings(), _policy(), store)

        with pytest.raises(BreakGlassError, match="justification"):
            svc.submit_request(ses["support_ravi"], "postgres", "customers", "mob_no", "short")

        req = svc.submit_request(
            ses["support_ravi"], "postgres", "customers", "mob_no",
            "Customer verification for dispute ticket TKT-101",
        )
        assert req.status == "PENDING"
        assert not store.is_break_glass_active(
            username="support_ravi", table_name="customers", column_name="mob_no"
        )

        # Support cannot approve its own request (blocked by RBAC AND self-approval guard)
        with pytest.raises(AuthorizationError):
            svc.approve_request(ses["support_ravi"], req.request_id, 15)
        with pytest.raises(AuthorizationError):
            svc.approve_request(ses["auditor_vikram"], req.request_id, 15)
        with pytest.raises(AuthorizationError):
            svc.approve_request(ses["analyst_kavya"], req.request_id, 15)

        # Even store-level self-approval raises PermissionError
        with pytest.raises(PermissionError):
            store.decide_break_glass_request(
                request_id=req.request_id, approver="support_ravi",
                approve=True, duration_minutes=15,
            )

    def test_approval_user_field_isolation_expiry_and_revocation(self):
        store = _seed_store_with_scan()
        ses = _sessions(store)
        svc = BreakGlassService(_settings(), _policy(), store)

        req1 = svc.submit_request(
            ses["support_ravi"], "postgres", "customers", "mob_no",
            "Customer called to confirm phone mismatch",
        )
        _, grant = svc.approve_request(ses["admin_anita"], req1.request_id, 15, note="Approved")

        # Active ONLY for support_ravi and customers.mob_no
        assert store.is_break_glass_active(username="support_ravi", table_name="customers", column_name="mob_no")
        assert not store.is_break_glass_active(username="support_ravi", table_name="customers", column_name="emailid")
        assert not store.is_break_glass_active(username="support_neha", table_name="customers", column_name="mob_no")
        assert svc.remaining_seconds(grant) > 0

        # Support sees only own requests/grants
        assert len(svc.list_requests(ses["support_ravi"])) == 1
        assert len(svc.list_requests(ses["support_neha"])) == 0

        # Revocation immediately disables access and audits
        revoked = svc.revoke_grant(ses["admin_anita"], grant.grant_id)
        assert revoked.grant_status == "REVOKED"
        assert not store.is_break_glass_active(username="support_ravi", table_name="customers", column_name="mob_no")
        assert svc.remaining_seconds(revoked) == 0

        # Second request: test rejection never reveals and expiry stops access
        req2 = svc.submit_request(
            ses["support_ravi"], "postgres", "customers", "emailid",
            "Need email confirmation for fraud escalation",
        )
        rej = svc.reject_request(ses["admin_anita"], req2.request_id, reason="Insufficient ticket ID")
        assert rej.status == "REJECTED"
        assert not store.is_break_glass_active(username="support_ravi", table_name="customers", column_name="emailid")

        req3 = svc.submit_request(
            ses["support_ravi"], "postgres", "customers", "emailid",
            "Verified ticket TKT-9988 email mismatch",
        )
        _, grant3 = svc.approve_request(ses["admin_anita"], req3.request_id, 10)
        # Simulate clock passing past expiry
        grant3.expires_at = utc_now() - timedelta(seconds=5)
        assert not store.is_break_glass_active(username="support_ravi", table_name="customers", column_name="emailid")
        grants = svc.list_grants(ses["auditor_vikram"], status="EXPIRED")
        assert any(g.grant_id == grant3.grant_id for g in grants)

        # Verify audit events emitted for every transition
        ev_types = {e.event_type for e in store.list_audit_events(limit=100)}
        assert {
            "BREAK_GLASS_REQUESTED",
            "BREAK_GLASS_APPROVED",
            "BREAK_GLASS_REVOKED",
            "BREAK_GLASS_REJECTED",
            "BREAK_GLASS_EXPIRED",
        } <= ev_types
