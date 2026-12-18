"""Phase D unit tests: Exposure Map matching, zero-plaintext invariant, and verification."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

import pytest
import yaml

from pii_scanner.adapters.base import AbstractAdapter, ColumnInfo
from pii_scanner.auth import AuthService, AuthorizationError
from pii_scanner.crypto import compute_hmac_token
from pii_scanner.security_store import MemorySecurityStore
from pii_scanner.services.exposure_service import ExposureMapService, extract_valid_cards


def _policy() -> dict:
    return yaml.safe_load((Path(__file__).parent.parent / "policy.yaml").read_text())


def _settings() -> dict:
    return {
        "pg_host": "127.0.0.1", "pg_port": 55432, "pg_db": "saffron_bank",
        "pg_user": "saffron", "pg_password": "saffron_local_only",
        "mysql_host": "127.0.0.1", "mysql_port": 53306, "mysql_db": "saffron_bank",
        "mysql_user": "saffron", "mysql_password": "saffron_local_only",
        "mysql_root_password": "root_local_only",
        "hmac_key": "0123456789abcdef" * 4,
    }


class StubExposureAdapter(AbstractAdapter):
    def __init__(self, data: dict[str, tuple[list[ColumnInfo], dict[str, list[str | None]]]]) -> None:
        self._data = data

    def list_tables(self) -> list[str]:
        return list(self._data.keys())

    def list_columns(self, table: str) -> list[ColumnInfo]:
        return self._data[table][0]

    def stream_column_values(
        self, table: str, column: str, batch_size: int = 500, sample_size: int = 0
    ) -> Iterator[list[str | None]]:
        vals = self._data[table][1].get(column, [])
        yield vals[:sample_size] if sample_size > 0 else vals

    def close(self) -> None:
        pass


def _sessions(store: MemorySecurityStore):
    auth = AuthService(_settings(), _policy(), offline_store=store)
    creds = {
        "admin_anita": "Admin",
        "analyst_kavya": "Analyst",
        "support_ravi": "Support",
        "auditor_vikram": "Auditor",
    }
    return {
        u: auth.authenticate(u, "pw", "postgres", _verifier=lambda un, pw, db: (creds[un], "test"))
        for u in creds
    }


class TestExposureMatchingAndSafety:
    def test_luhn_filtering_hmac_correlation_and_zero_plaintext(self):
        card1 = "4111 1111 1111 1111"     # spaced Luhn-valid
        card1_plain = "4111111111111111"
        card2 = "5555555555554444"        # Luhn-valid
        non_luhn_txn = "1234567890123456" # 16 digits, invalid Luhn (must be excluded)

        stub = StubExposureAdapter({
            "cards": (
                [ColumnInfo("cards", "CARD_NO", "varchar", False)],
                {"CARD_NO": [card1, card2]},
            ),
            "transactions": (
                [
                    ColumnInfo("transactions", "ref_no", "varchar", True),
                    ColumnInfo("transactions", "narration", "text", False),
                ],
                {
                    "ref_no": [card1_plain, card1_plain, non_luhn_txn, "SAFFN12345"],
                    "narration": [f"POS payment via {card1}", "Salary credit"],
                },
            ),
            "support_tickets": (
                [ColumnInfo("support_tickets", "ticket_text", "text", False)],
                {"ticket_text": [f"Card {card1_plain} blocked", f"Check {card2}"]},
            ),
        })

        store = MemorySecurityStore()
        ses = _sessions(store)
        svc = ExposureMapService(
            _settings(), _policy(), store,
            adapter_factory=lambda s, db: stub,
            protection_verifier=lambda db, locs: {
                loc: {"status": "MASKED", "roles": {"Support": "MASKED", "Analyst": "MASKED", "Auditor": "MASKED"}}
                for loc in locs
            },
        )

        snap = svc.scan_exposure(ses["admin_anita"], "postgres")
        # 2 unique Luhn-valid cards (non_luhn_txn excluded)
        assert snap.unique_cards_count == 2
        assert snap.multi_location_cards_count == 2
        assert snap.total_occurrences == 7  # card1: 1+2+1+1=5, card2: 1+1=2
        assert snap.location_counts == {
            "cards.CARD_NO": 2,
            "support_tickets.ticket_text": 2,
            "transactions.narration": 1,
            "transactions.ref_no": 2,
        }

        # Verify card1 HMAC normalization matches spaced vs unspaced
        expected_hmac1 = compute_hmac_token(card1_plain, _settings()["hmac_key"])
        card1_rec = next(c for c in snap.cards if c.card_hmac == expected_hmac1)
        assert card1_rec.total_occurrences == 5
        assert card1_rec.locations["transactions.ref_no"] == 2
        assert card1_rec.locations["cards.CARD_NO"] == 1
        assert card1_rec.locations["transactions.narration"] == 1
        assert card1_rec.locations["support_tickets.ticket_text"] == 1

        # Plaintext card digits and HMAC key must NEVER appear anywhere in persisted snapshot
        serialized = json.dumps({
            "locs": snap.location_counts,
            "prot": snap.protection_status,
            "cards": [(c.card_hmac, c.locations) for c in snap.cards],
        })
        assert "4111" not in serialized
        assert "5555" not in serialized
        assert _settings()["hmac_key"] not in serialized

    def test_protection_unknown_and_unmasked_never_assumed_masked(self):
        stub = StubExposureAdapter({
            "cards": (
                [ColumnInfo("cards", "CARD_NO", "varchar", False)],
                {"CARD_NO": ["4111111111111111"]},
            ),
        })
        store = MemorySecurityStore()
        ses = _sessions(store)

        # Case 1: verification fails / incomplete -> UNKNOWN (never MASKED)
        svc_unknown = ExposureMapService(
            _settings(), _policy(), store,
            adapter_factory=lambda s, db: stub,
            protection_verifier=lambda db, locs: {
                loc: {"status": "UNKNOWN", "roles": {"Support": "UNKNOWN (connection failed)"}}
                for loc in locs
            },
        )
        snap_u = svc_unknown.scan_exposure(ses["admin_anita"], "postgres")
        assert snap_u.protection_status["overall"] == "UNKNOWN"
        assert snap_u.cards[0].protection_status == "UNKNOWN"

        # Case 2: raw leak -> UNMASKED
        svc_unmasked = ExposureMapService(
            _settings(), _policy(), store,
            adapter_factory=lambda s, db: stub,
            protection_verifier=lambda db, locs: {
                loc: {"status": "UNMASKED", "roles": {"Support": "UNMASKED (raw leak)"}}
                for loc in locs
            },
        )
        snap_bad = svc_unmasked.scan_exposure(ses["admin_anita"], "postgres")
        assert snap_bad.protection_status["overall"] == "UNMASKED"

    def test_role_scoped_exposure_access(self):
        stub = StubExposureAdapter({
            "cards": ([ColumnInfo("cards", "CARD_NO", "varchar", False)], {"CARD_NO": ["4111111111111111"]}),
        })
        store = MemorySecurityStore()
        ses = _sessions(store)
        svc = ExposureMapService(
            _settings(), _policy(), store,
            adapter_factory=lambda s, db: stub,
            protection_verifier=lambda db, locs: {loc: {"status": "MASKED"} for loc in locs},
        )
        svc.scan_exposure(ses["admin_anita"], "postgres")

        # Support is denied Exposure Map completely
        with pytest.raises(AuthorizationError):
            svc.get_exposure_view(ses["support_ravi"], "postgres")
        # Analyst and Auditor cannot trigger scans
        for role_user in ("analyst_kavya", "auditor_vikram"):
            with pytest.raises(AuthorizationError):
                svc.scan_exposure(ses[role_user], "postgres")

        # Analyst sees permitted truncated identifier summary without admin internals
        analyst_view = svc.get_exposure_view(ses["analyst_kavya"], "postgres")
        assert analyst_view is not None
        assert analyst_view.overall_protection == "MASKED"
        assert "card_hmac" not in analyst_view.cards[0]
        assert analyst_view.cards[0]["card_identifier"].startswith("HMAC: ")

        # Admin sees full drill-down + card query
        admin_view = svc.get_exposure_view(ses["admin_anita"], "postgres")
        assert admin_view is not None
        assert "card_hmac" in admin_view.cards[0]
        ident = admin_view.cards[0]["card_identifier"]
        filtered = svc.get_exposure_view(ses["admin_anita"], "postgres", card_query=ident)
        assert filtered is not None and len(filtered.cards) == 1
