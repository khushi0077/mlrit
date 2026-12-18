"""Phase E unit tests: deterministic 10-rule alert engine, AI isolation & sanitizer."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest
import yaml

from pii_scanner.alerts.ai_analyzer import AIAnalyzer
from pii_scanner.alerts.models import SanitisedSecurityBundle
from pii_scanner.alerts.sanitizer import SanitizationError, sanitize_and_validate_outbound
from pii_scanner.alerts.service import SecurityAlertService
from pii_scanner.auth import AuthService, AuthorizationError
from pii_scanner.security_store import (
    AuditEventRecord,
    ExposureSnapshotRecord,
    MaskingHistoryRecord,
    MemorySecurityStore,
    ScanHistoryRecord,
    new_id,
    utc_now,
)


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
        "hmac_key": "0123456789abcdef" * 4,
        "ai_provider": "none",
        "ai_api_base_url": "",
        "ai_api_key": "",
        "ai_model": "",
        "ai_timeout_seconds": 5.0,
    }


def _sessions(store: MemorySecurityStore):
    auth = AuthService(_settings(), _policy(), offline_store=store)
    creds = {
        "admin_anita": "Admin",
        "support_ravi": "Support",
        "analyst_kavya": "Analyst",
        "auditor_vikram": "Auditor",
    }
    return {
        u: auth.authenticate(u, "pw", "postgres", _verifier=lambda un, pw, db: (creds[un], "test"))
        for u in creds
    }


class TestDeterministicAlertRules:
    def test_all_ten_alert_scenarios_trigger_with_evidence(self):
        store = MemorySecurityStore()
        ses = _sessions(store)
        now = utc_now()

        # 1 & 2 & 3: 5 break-glass requests for same field, 3 rejected
        for i in range(5):
            r = store.create_break_glass_request(
                request_id=f"BGR-{i}", requesting_user="support_ravi",
                database_id="postgres", table_name="customers",
                column_name="mob_no", justification=f"Ticket TKT-{i} verification",
            )
            if i < 3:
                store.decide_break_glass_request(
                    request_id=r.request_id, approver="admin_anita",
                    approve=False, decision_note="Not justified",
                )

        # 4 & 9: Expired grant attempt + Analyst SQL bypass attempt
        store.append_audit_event(
            AuditEventRecord(
                event_id="AUD-EXP-1", ts=now, actor="support_ravi", actor_role="Support",
                event_type="BREAK_GLASS_EXPIRED_ATTEMPT", severity="HIGH",
                database_id="postgres", resource="customers.mob_no", outcome="DENIED",
                details={"grant_id": "BGG-OLD"},
            )
        )
        store.append_audit_event(
            AuditEventRecord(
                event_id="AUD-SQL-1", ts=now, actor="analyst_kavya", actor_role="Analyst",
                event_type="SUSPICIOUS_SQL_ATTEMPT", severity="HIGH",
                database_id="postgres", resource="role_analyst", outcome="DENIED",
                details={"reason": "public.customers access blocked"},
            )
        )

        # 5 & 10: Scan history showing drift + unexpected PII in safe-named column (`status`)
        store.record_scan(
            ScanHistoryRecord(
                scan_id="SCN-1", ts=now - timedelta(hours=2), database_id="postgres",
                triggered_by="admin_anita", table_count=1, column_count=2,
                tag_counts={"NON_SENSITIVE": 1, "PII_HIGH": 1},
                columns=[
                    {"table": "accounts", "column": "acct_status", "tag": "NON_SENSITIVE", "pii_types": []},
                    {"table": "customers", "column": "mob_no", "tag": "PII_HIGH", "pii_types": ["PHONE"]},
                ],
            )
        )
        store.record_scan(
            ScanHistoryRecord(
                scan_id="SCN-2", ts=now, database_id="postgres",
                triggered_by="admin_anita", table_count=1, column_count=2,
                tag_counts={"PII_HIGH": 1, "NON_SENSITIVE": 1},
                columns=[
                    {"table": "accounts", "column": "acct_status", "tag": "PII_HIGH", "pii_types": ["PHONE"]},
                    {"table": "customers", "column": "mob_no", "tag": "NON_SENSITIVE", "pii_types": []},
                ],
            )
        )

        # 6: Masking integrity failure
        store.record_masking_run(
            MaskingHistoryRecord(
                run_id="MSK-FAIL", ts=now, database_id="postgres", operation="AUDIT",
                actor="admin_anita", checksum_verified=False, residual_count=3,
                status="FAILED", summary={},
            )
        )

        # 7 & 8: Exposure spike + UNMASKED protection
        store.save_exposure_snapshot(
            ExposureSnapshotRecord(
                snapshot_id="EXP-1", ts=now - timedelta(hours=2), database_id="postgres",
                triggered_by="admin_anita", unique_cards_count=10, total_occurrences=100,
                multi_location_cards_count=5, location_counts={"cards.CARD_NO": 100},
                protection_status={"overall": "MASKED", "locations": {"cards.CARD_NO": {"status": "MASKED"}}},
            )
        )
        store.save_exposure_snapshot(
            ExposureSnapshotRecord(
                snapshot_id="EXP-2", ts=now, database_id="postgres",
                triggered_by="admin_anita", unique_cards_count=12, total_occurrences=250,
                multi_location_cards_count=8,
                location_counts={"cards.CARD_NO": 100, "transactions.ref_no": 150},
                protection_status={
                    "overall": "UNMASKED",
                    "locations": {
                        "cards.CARD_NO": {"status": "MASKED"},
                        "transactions.ref_no": {"status": "UNMASKED"},
                    },
                },
            )
        )

        svc = SecurityAlertService(_settings(), _rules(), store)
        alerts, ai_res = svc.run_analysis(ses["admin_anita"], "postgres")

        assert ai_res.status == "DISABLED"
        titles = {a.title for a in alerts}
        assert "Unusual increase in Break-Glass access requests" in titles
        assert "Repeated Break-Glass requests for same sensitive field" in titles
        assert "Repeated rejected Break-Glass requests" in titles
        assert "Access attempts involving expired or revoked Break-Glass grant" in titles
        assert "Unexpected sensitive PII detected in safe-named column(s)" in titles
        assert "Masking integrity verification failure" in titles
        assert "Unusual card exposure increase across database locations" in titles
        assert "Unmasked card exposure confirmed on restricted views" in titles
        assert "Repeated Analyst SQL masking-bypass or forbidden-schema attempts" in titles
        assert "Unexpected change in sensitive-column classification" in titles

        # Every alert has required fields
        for a in alerts:
            assert a.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            assert a.evidence
            assert a.explanation
            assert a.recommendation
            assert a.status == "OPEN"

    def test_clean_state_produces_zero_fabricated_alerts(self):
        store = MemorySecurityStore()
        ses = _sessions(store)
        svc = SecurityAlertService(_settings(), _rules(), store)
        alerts, ai_res = svc.run_analysis(ses["admin_anita"], "postgres")
        assert alerts == []
        assert ai_res.status == "DISABLED"


class TestAlertRBACAndLifecycle:
    def test_auditor_read_only_and_support_analyst_denied(self):
        store = MemorySecurityStore()
        ses = _sessions(store)
        now = utc_now()
        store.record_masking_run(
            MaskingHistoryRecord(
                run_id="MSK-1", ts=now, database_id="postgres", operation="AUDIT",
                actor="admin_anita", checksum_verified=True, residual_count=2,
                status="FAILED", summary={},
            )
        )
        svc = SecurityAlertService(_settings(), _rules(), store)
        alerts, _ = svc.run_analysis(ses["admin_anita"], "postgres")
        aid = alerts[0].alert_id

        # Support & Analyst cannot list or manage alerts
        for role_u in ("support_ravi", "analyst_kavya"):
            with pytest.raises(AuthorizationError):
                svc.list_alerts(ses[role_u])
            with pytest.raises(AuthorizationError):
                svc.run_analysis(ses[role_u], "postgres")

        # Auditor can read, cannot acknowledge/resolve
        assert len(svc.list_alerts(ses["auditor_vikram"])) == 1
        assert svc.get_alert_detail(ses["auditor_vikram"], aid).alert_id == aid
        with pytest.raises(AuthorizationError):
            svc.acknowledge_alert(ses["auditor_vikram"], aid)
        with pytest.raises(AuthorizationError):
            svc.resolve_alert(ses["auditor_vikram"], aid, "Closed")

        # Admin can acknowledge & resolve
        ack = svc.acknowledge_alert(ses["admin_anita"], aid)
        assert ack.status == "ACKNOWLEDGED"
        res = svc.resolve_alert(ses["admin_anita"], aid, "Re-applied masking and audited 0 residual.")
        assert res.status == "RESOLVED"


class TestAISanitizationAndDegradation:
    def test_outbound_sanitizer_blocks_pii_and_secrets(self):
        rules = _rules()
        with pytest.raises(SanitizationError):
            sanitize_and_validate_outbound({"note": "4111111111111111"}, rules)
        with pytest.raises(SanitizationError):
            sanitize_and_validate_outbound({"note": "call 9000012345"}, rules)
        with pytest.raises(SanitizationError):
            sanitize_and_validate_outbound({"hmac_key": "abc"}, rules)
        with pytest.raises(SanitizationError):
            sanitize_and_validate_outbound({"note": "leaked_secret_val"}, rules, forbidden_secrets=["leaked_secret_val"])

        clean = sanitize_and_validate_outbound({"total_events": 4, "resource": "customers.mob_no"}, rules)
        assert clean["total_events"] == 4

    def test_ai_unavailable_degrades_gracefully_without_blocking(self):
        mock_client = MagicMock(spec=httpx.Client)
        mock_client.post.side_effect = httpx.ConnectError("Connection refused")

        analyzer = AIAnalyzer(
            {"provider": "openai_compatible", "base_url": "http://127.0.0.1:9999", "model": "local"},
            _rules(),
            http_client=mock_client,
        )
        bundle = SanitisedSecurityBundle(
            database_id="postgres",
            generated_at="2026-12-18T12:00:00Z",
            deterministic_alerts=[],
            audit_summary={},
            break_glass_summary={},
            exposure_summary={},
            masking_summary={},
            scan_summary={},
        )
        res = analyzer.analyze(bundle)
        assert res.status == "UNAVAILABLE"
        assert res.correlated_notes == []
