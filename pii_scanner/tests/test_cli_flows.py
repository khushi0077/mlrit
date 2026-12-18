"""Phase F unit tests: Rich interactive CLI flows and backward-compatible Click CLI."""

from __future__ import annotations

import io
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner
from rich.console import Console

from pii_scanner.auth import AuthService
from pii_scanner.cli import cli, console_cmd
from pii_scanner.security_store import (
    ExposureCardRecord,
    ExposureSnapshotRecord,
    MaskingHistoryRecord,
    MemorySecurityStore,
    ScanHistoryRecord,
    new_id,
    utc_now,
)
from pii_scanner.ui.app import SaffronCLIApp
from pii_scanner.ui.console import UIRenderer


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
        "batch_size": 500, "sample_size": 0, "hmac_key": "0123456789abcdef" * 4,
        "ai_provider": "none", "ai_api_base_url": "", "ai_api_key": "", "ai_model": "",
        "ai_timeout_seconds": 5.0,
    }


class ScriptedRenderer(UIRenderer):
    """Deterministic scripted UIRenderer for testing interactive CLI menus."""

    def __init__(self, inputs: list[str], confirms: list[bool] | None = None) -> None:
        self._buf = io.StringIO()
        super().__init__(Console(file=self._buf, force_terminal=False, width=120))
        self._inputs = iter(inputs)
        self._confirms = iter(confirms or [])

    @property
    def output(self) -> str:
        return self._buf.getvalue()

    def ask_text(self, label: str, *, default: str | None = None, password: bool = False) -> str:
        val = next(self._inputs)
        return val if val != "" or default is None else default

    def ask_confirm(self, label: str, *, default: bool = False) -> bool:
        return next(self._confirms, default)

    def print_menu(self, title: str, options, *, back: bool = False) -> str:
        self.console.print(f"MENU:{title}")
        for k, d in options:
            self.console.print(f"  [{k}] {d}")
        return next(self._inputs)


class TestCLIBackwardCompatibility:
    def test_existing_subcommands_remain_registered(self):
        runner = CliRunner()
        res = runner.invoke(cli, ["--help"])
        assert res.exit_code == 0
        for cmd in ("scan", "apply", "remove", "audit", "evaluate", "console"):
            assert cmd in res.output

    def test_no_role_escalation_option_exists(self):
        runner = CliRunner()
        for entry, args in [(cli, ["console", "--help"]), (console_cmd, ["--help"])]:
            res = runner.invoke(entry, args)
            assert res.exit_code == 0
            assert "--role" not in res.output


class TestRoleSpecificInteractiveFlows:
    def _seed(self) -> MemorySecurityStore:
        store = MemorySecurityStore()
        now = utc_now()
        store.record_scan(
            ScanHistoryRecord(
                scan_id="SCN-TEST-1", ts=now, database_id="postgres",
                triggered_by="admin_anita", table_count=2, column_count=2,
                tag_counts={"PII_HIGH": 2},
                columns=[
                    {"table": "customers", "column": "mob_no", "data_type": "varchar", "tag": "PII_HIGH", "pii_types": ["PHONE"], "content_kind": "value"},
                    {"table": "cards", "column": "CARD_NO", "data_type": "varchar", "tag": "FINANCIAL_CONFIDENTIAL", "pii_types": ["CARD_NUMBER"], "content_kind": "value"},
                ],
            )
        )
        store.record_masking_run(
            MaskingHistoryRecord(
                run_id="MSK-TEST-1", ts=now, database_id="postgres", operation="AUDIT",
                actor="admin_anita", checksum_verified=True, residual_count=0,
                status="SUCCESS", summary={},
            )
        )
        store.save_exposure_snapshot(
            ExposureSnapshotRecord(
                snapshot_id="EXP-TEST-1", ts=now, database_id="postgres",
                triggered_by="admin_anita", unique_cards_count=1, total_occurrences=4,
                multi_location_cards_count=1,
                location_counts={"cards.CARD_NO": 1, "transactions.ref_no": 3},
                protection_status={
                    "overall": "MASKED",
                    "locations": {
                        "cards.CARD_NO": {"status": "MASKED"},
                        "transactions.ref_no": {"status": "MASKED"},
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

    def test_support_login_and_break_glass_submission_via_ui(self):
        store = self._seed()
        auth = AuthService(_settings(), _policy(), offline_store=store)
        auth.authenticate = lambda u, p, db: AuthService(  # type: ignore[method-assign]
            _settings(), _policy(), offline_store=store
        ).authenticate(u, p, db, _verifier=lambda un, pw, d: ("Support", "test"))

        ui = ScriptedRenderer(
            inputs=[
                "postgres", "support_ravi", "pw",
                "3", "postgres", "customers", "mob_no",
                "Verifying disputed OTP delivery for TKT-551",
                "4",
                "0",
            ],
            confirms=[True],
        )
        app = SaffronCLIApp(_settings(), _policy(), _rules(), renderer=ui, auth_service=auth, offline_store=store)
        rc = app.run()
        assert rc == 0
        assert "Support Operations Console" in ui.output
        assert "Admin Control Center" not in ui.output
        assert "Submitted! Request ID:" in ui.output
        assert len(store.list_break_glass_requests(requesting_user="support_ravi")) == 1

    def test_auditor_login_sees_read_only_portal_and_exposure_summary(self):
        store = self._seed()
        auth = AuthService(_settings(), _policy(), offline_store=store)
        auth.authenticate = lambda u, p, db: AuthService(  # type: ignore[method-assign]
            _settings(), _policy(), offline_store=store
        ).authenticate(u, p, db, _verifier=lambda un, pw, d: ("Auditor", "test"))

        ui = ScriptedRenderer(inputs=["postgres", "auditor_vikram", "pw", "1", "2", "4", "0"])
        app = SaffronCLIApp(_settings(), _policy(), _rules(), renderer=ui, auth_service=auth, offline_store=store)
        rc = app.run()
        assert rc == 0
        assert "Auditor Compliance Portal (Read-Only)" in ui.output
        assert "SCN-TEST-1" in ui.output
        assert "MSK-TEST-1" in ui.output
        assert "HMAC: 8f2a...c913" in ui.output
        assert "Admin Control Center" not in ui.output

    def test_admin_login_runs_alerts_and_views_exposure(self):
        store = self._seed()
        auth = AuthService(_settings(), _policy(), offline_store=store)
        auth.authenticate = lambda u, p, db: AuthService(  # type: ignore[method-assign]
            _settings(), _policy(), offline_store=store
        ).authenticate(u, p, db, _verifier=lambda un, pw, d: ("Admin", "test"))

        ui = ScriptedRenderer(inputs=["postgres", "admin_anita", "pw", "6", "2", "B", "7", "1", "B", "0"])
        app = SaffronCLIApp(_settings(), _policy(), _rules(), renderer=ui, auth_service=auth, offline_store=store)
        rc = app.run()
        assert rc == 0
        assert "Admin Control Center" in ui.output
        assert "HMAC: 8f2a...c913" in ui.output
        assert "AI provider is disabled" in ui.output

    def test_analyst_login_sees_masked_workspace_only(self):
        store = self._seed()
        auth = AuthService(_settings(), _policy(), offline_store=store)
        auth.authenticate = lambda u, p, db: AuthService(  # type: ignore[method-assign]
            _settings(), _policy(), offline_store=store
        ).authenticate(u, p, db, _verifier=lambda un, pw, d: ("Analyst", "test"))

        ui = ScriptedRenderer(inputs=["postgres", "analyst_kavya", "pw", "1", "3", "4", "0"])
        app = SaffronCLIApp(_settings(), _policy(), _rules(), renderer=ui, auth_service=auth, offline_store=store)
        rc = app.run()
        assert rc == 0
        assert "Analyst Workspace" in ui.output
        assert "HMAC: 8f2a...c913" in ui.output
        assert "Admin Control Center" not in ui.output
