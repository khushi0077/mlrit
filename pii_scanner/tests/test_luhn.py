"""Tests for Luhn check and card-number detector."""

import pytest

from pii_scanner.detectors.luhn import luhn_check
from pii_scanner.detectors.regex_detector import RegexDetector

# Minimal rules dict with only the card_luhn detector.
_RULES_CARD_ONLY: dict = {
    "regex_detectors": [
        {
            "name": "card_luhn",
            "pii_type": "CARD_NUMBER",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "validated": True,
            "min_count": 1,
            "pattern": r"\b(?:\d[ -]?){12,18}\d\b",
            "require_luhn": True,
            "below_threshold_tag": "REVIEW",
        }
    ],
    "upi_handles": [],
}


# ── Luhn pass / fail ─────────────────────────────────────────────────────────

class TestLuhn:
    def test_visa_test_card_passes(self):
        # 4111111111111111 is a standard Visa test card
        assert luhn_check("4111111111111111") is True

    def test_mastercard_test_card_passes(self):
        # 5555555555554444
        assert luhn_check("5555555555554444") is True

    def test_bad_card_fails(self):
        assert luhn_check("4111111111111112") is False

    def test_all_zeros_passes_luhn_but_not_a_real_card(self):
        # 16 zeros: sum of digits is 0, which is divisible by 10, so Luhn passes.
        # Luhn alone cannot reject this; card-prefix / BIN checks are out of scope.
        assert luhn_check("0000000000000000") is True

    def test_one_digit_off_fails(self):
        # Flip the last digit of a known-good card to make it fail
        assert luhn_check("4111111111111112") is False

    def test_too_short_fails(self):
        assert luhn_check("123456789012") is False  # 12 digits, below 13

    def test_with_spaces_passes(self):
        # Same as 4111111111111111 with spaces
        assert luhn_check("4111 1111 1111 1111") is True

    def test_with_dashes_passes(self):
        assert luhn_check("4111-1111-1111-1111") is True

    def test_non_digit_input_fails(self):
        assert luhn_check("ABCDEFGHIJKLMNO") is False

    def test_single_valid_check_digit(self):
        # Minimal Luhn-valid number: 18 → 1*2=2, +8=10, sum=10 ✓
        assert luhn_check("18") is False  # too short (< 13 digits)


# ── 16-digit txn_id must NOT be tagged as card ────────────────────────────────

class TestTxnIdNotCard:
    """A 16-digit transaction ID that fails Luhn must not be tagged CARD_NUMBER."""

    def _make_non_luhn_16digit(self) -> str:
        """Return a 16-digit string that fails Luhn."""
        # 1234567890123456 – last digit is wrong for Luhn
        base = "1234567890123456"
        assert not luhn_check(base), "fixture is accidentally Luhn-valid"
        return base

    def test_non_luhn_16digit_not_flagged(self):
        txn_id = self._make_non_luhn_16digit()
        det = RegexDetector(_RULES_CARD_ONLY)
        hits = det.scan_batches(iter([[txn_id]]), "value")
        assert hits == [], f"Expected no hits, got {hits}"

    def test_luhn_valid_16digit_is_flagged(self):
        card = "4111111111111111"
        det = RegexDetector(_RULES_CARD_ONLY)
        hits = det.scan_batches(iter([[card]]), "value")
        assert len(hits) == 1
        assert hits[0].pii_type == "CARD_NUMBER"

    def test_rare_card_among_clean_values(self):
        """One Luhn-valid card in 100 non-PII values must still flag the column."""
        values = ["ABCDEFGH12345678"] * 99 + ["4111111111111111"]
        det = RegexDetector(_RULES_CARD_ONLY)
        hits = det.scan_batches(iter([values]), "value")
        # Should fire: validated=True, so 1 hit is enough
        assert any(h.pii_type == "CARD_NUMBER" for h in hits), (
            "Rare card number must flag the column even at ~1% match rate"
        )
        card_hit = next(h for h in hits if h.pii_type == "CARD_NUMBER")
        assert card_hit.match_count == 1
        assert card_hit.tag == "FINANCIAL_CONFIDENTIAL"
