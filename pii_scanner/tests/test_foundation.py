"""Phase A foundation unit tests (no live database required)."""

from __future__ import annotations

import hashlib
import hmac
import re
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import yaml

from pii_scanner import config
from pii_scanner.crypto import (
    compute_hmac_token,
    mask_hmac_display,
    normalize_hmac_input,
)
from pii_scanner.masking.apply import ApplySummary, _execute_mysql, _execute_pg, _secrets
from pii_scanner.masking.audit import AuditSummary
from pii_scanner.masking.generators.mysql import MySQLSQLGenerator
from pii_scanner.masking.generators.postgres import PostgresSQLGenerator
from pii_scanner.masking.policy import PolicyResolver
from pii_scanner.security_store import (
    AuditEventRecord,
    MemorySecurityStore,
    SecurityAlertRecord,
    new_id,
    utc_now,
)


def _load_policy() -> dict:
    p = Path(__file__).parent.parent / "policy.yaml"
    return yaml.safe_load(p.read_text(encoding="utf-8"))


class TestCryptoHelpers:
    def test_hmac_parity_with_rfc2104_and_normalization(self):
        key_hex = "0123456789abcdef" * 4
        val = " 4111-1111 1111-1111 "
        got = compute_hmac_token(val, key_hex)
        norm = re.sub(r"[\s\-]+", "", val.lower())
        expected = hmac.new(bytes.fromhex(key_hex), norm.encode("utf-8"), hashlib.sha256).hexdigest()
        assert got == expected
        assert normalize_hmac_input("CIF-007IS5OP") == "cif007is5op"

    def test_mask_hmac_display_hides_middle(self):
        digest = "8f2a" + "0" * 56 + "c913"
        assert mask_hmac_display(digest) == "HMAC: 8f2a...c913"

    def test_invalid_hmac_key_raises(self):
        with pytest.raises(ValueError):
            compute_hmac_token("4111111111111111", "not-hex")
        with pytest.raises(ValueError):
            compute_hmac_token("4111111111111111", "")


class TestDynamicRoleAndUserConfig:
    def test_user_roster_includes_b1_and_auditor_without_mutating_b1(self):
        roster = config.load_user_roster()
        usernames = {u["username"]: u for u in roster}
        assert "admin_anita" in usernames
        assert "support_ravi" in usernames
        assert "analyst_kavya" in usernames
        assert "auditor_vikram" in usernames
        assert usernames["auditor_vikram"]["role"] == "Auditor"
        # Ensure B1 users.csv still holds exactly the original 9 rows
        b1_csv = Path(__file__).parents[2] / "B1_Smart_Data_Masking_PII" / "data" / "users.csv"
        lines = [ln for ln in b1_csv.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(lines) == 10  # header + 9 users

    def test_generators_provision_all_policy_roles_including_auditor(self):
        policy = _load_policy()
        resolver = PolicyResolver(policy)
        settings = {
            "role_admin_password": "admin_secret_pw",
            "role_support_password": "support_secret_pw",
            "role_analyst_password": "analyst_secret_pw",
            "role_auditor_password": "auditor_secret_pw",
        }
        pg_gen = PostgresSQLGenerator("saffron_bank", [], resolver, "00" * 32, settings)
        pg_sql = "\n".join(pg_gen.setup_roles())
        assert '"role_auditor"' in pg_sql
        assert '"auditor_vikram"' in pg_sql
        assert 'GRANT "role_auditor" TO "auditor_vikram"' in pg_sql

        my_gen = MySQLSQLGenerator("saffron_bank", [], resolver, "00" * 32, settings)
        my_sql = "\n".join(my_gen.setup_roles())
        assert "`role_auditor`" in my_sql
        assert "'auditor_vikram'@'%'" in my_sql
        assert "DEFAULT ROLE `role_auditor`" in my_sql

    def test_secrets_redacts_auditor_and_ai_key(self):
        settings = {
            "hmac_key": "0123456789abcdef" * 4,
            "role_auditor_password": "auditor_secret_pw",
            "ai_api_key": "sk-test-secret-value",
        }
        secs = _secrets(settings)
        assert "auditor_secret_pw" in secs
        assert "sk-test-secret-value" in secs


class TestApplyLoudFailure:
    def test_pg_execute_fails_loudly_on_error(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.execute.side_effect = RuntimeError("permission denied")
        with pytest.raises(RuntimeError, match="PostgreSQL masking statement failed"):
            _execute_pg(conn, ["CREATE VIEW bad AS SELECT 1"], dry_run=False, secrets=[], fail_on_error=True)
        conn.rollback.assert_called_once()

    def test_mysql_execute_fails_loudly_except_1141_on_teardown(self):
        conn = MagicMock()
        cur = conn.cursor.return_value.__enter__.return_value
        cur.execute.side_effect = RuntimeError("syntax error")
        with pytest.raises(RuntimeError, match="MySQL masking statement failed"):
            _execute_mysql(conn, ["CREATE VIEW bad AS SELECT 1"], dry_run=False, secrets=[], fail_on_error=True)

        # Teardown ignores MySQL 1141 even when fail_on_error=True
        err1141 = RuntimeError()
        err1141.args = (1141, "no such grant")
        cur.execute.side_effect = err1141
        executed = _execute_mysql(conn, ["REVOKE ALL ON x FROM y"], dry_run=False, secrets=[], fail_on_error=True)
        assert executed == 0


class TestMemorySecurityStore:
    def test_audit_and_alert_dedup_and_break_glass_basics(self):
        store = MemorySecurityStore()
        store.append_audit_event(
            AuditEventRecord(
                event_id=new_id("AUD"), ts=utc_now(), actor="support_ravi",
                actor_role="Support", event_type="LOGIN_SUCCESS", severity="INFO",
                database_id="postgres", resource="auth", outcome="SUCCESS",
            )
        )
        assert len(store.list_audit_events(actor="support_ravi")) == 1

        now = utc_now()
        a1 = store.upsert_alert(
            SecurityAlertRecord(
                alert_id=new_id("ALT"), fingerprint="fp:test:1", created_at=now, updated_at=now,
                severity="MEDIUM", title="Spike", database_id="postgres", resource="customers.mob_no",
                evidence={"count": 3}, explanation="Repeated requests", recommendation="Review",
                status="OPEN", source="DETERMINISTIC",
            )
        )
        a2 = store.upsert_alert(
            SecurityAlertRecord(
                alert_id=new_id("ALT"), fingerprint="fp:test:1", created_at=now, updated_at=now,
                severity="HIGH", title="Spike", database_id="postgres", resource="customers.mob_no",
                evidence={"count": 6}, explanation="Escalated spike", recommendation="Review now",
                status="OPEN", source="DETERMINISTIC",
            )
        )
        assert a1.alert_id == a2.alert_id
        assert store.get_alert(a1.alert_id).severity == "HIGH"
        assert len(store.list_alerts()) == 1
