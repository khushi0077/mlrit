"""Tests for regex detectors, overlap logic and threshold/fail-closed policy."""

import pytest

from pii_scanner.detectors.regex_detector import (
    RegexDetector,
    _has_91_prefix,
    _is_aadhaar_grouped,
)

# Shared minimal rules used across multiple tests.
_RULES: dict = {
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
        },
        {
            "name": "pan",
            "pii_type": "PAN",
            "tag": "PII_HIGH",
            "validated": True,
            "min_count": 1,
            "pattern": r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
        {
            "name": "aadhaar",
            "pii_type": "AADHAAR",
            "tag": "PII_HIGH",
            "validated": True,
            "min_count": 1,
            "pattern": r"\b\d{4}[ -]\d{4}[ -]\d{4}\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
        {
            "name": "aadhaar_bare",
            "pii_type": "AADHAAR",
            "tag": "PII_HIGH",
            "validated": False,
            "min_count": 1,
            "pattern": r"\b\d{12}\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
            "exclude_if_luhn": True,
            "exclude_if_phone": True,
        },
        {
            "name": "ssn",
            "pii_type": "SSN",
            "tag": "PII_HIGH",
            "validated": True,
            "min_count": 1,
            "pattern": r"\b(?!000|666)[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
        {
            "name": "phone_in",
            "pii_type": "PHONE",
            "tag": "PII_HIGH",
            "validated": False,
            "min_count": 1,
            "pattern": r"(?:(?:\+91|0091|91(?=\d{10}\b))[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
        {
            "name": "email",
            "pii_type": "EMAIL",
            "tag": "PII_HIGH",
            "validated": False,
            "min_count": 1,
            "pattern": r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
        {
            "name": "ifsc",
            "pii_type": "IFSC",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "validated": True,
            "min_count": 1,
            "pattern": r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
    ],
    "upi_handles": ["saffronupi", "oksbi", "okaxis", "paytm", "ybl"],
}


# ── PAN detection ─────────────────────────────────────────────────────────────

class TestPAN:
    def test_valid_pan_flagged(self):
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["ABCDE0000F"]]), "value")
        assert any(h.pii_type == "PAN" for h in hits)

    def test_invalid_pan_not_flagged(self):
        # 12 digits is NOT PAN (PAN is AAAAA9999A)
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["123456789012"]]), "value")
        pan_hits = [h for h in hits if h.pii_type == "PAN"]
        assert pan_hits == [], "12-digit string must not match PAN pattern"

    def test_pan_validated_one_hit_enough(self):
        values = ["JUNK_VALUE"] * 50 + ["ABCDE0000F"]
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([values]), "value")
        assert any(h.pii_type == "PAN" for h in hits)


# ── SSN detection ─────────────────────────────────────────────────────────────

class TestSSN:
    def test_ssn_format_flagged(self):
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["901-23-4567"]]), "value")
        assert any(h.pii_type == "SSN" for h in hits)

    def test_ssn_one_hit_flags_column(self):
        """Even one SSN in 200 junk rows flags the column."""
        values = ["NOT_AN_SSN"] * 199 + ["901-23-4567"]
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([values]), "value")
        assert any(h.pii_type == "SSN" for h in hits)


# ── Aadhaar detection ─────────────────────────────────────────────────────────

class TestAadhaar:
    def test_grouped_with_spaces(self):
        """4-4-4 with spaces is unambiguous Aadhaar."""
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["1234 5678 9012"]]), "value")
        assert any(h.pii_type == "AADHAAR" for h in hits)

    def test_grouped_with_dashes(self):
        """4-4-4 with dashes is unambiguous Aadhaar."""
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["1234-5678-9012"]]), "value")
        assert any(h.pii_type == "AADHAAR" for h in hits)

    def test_bare_12digit_no_luhn(self):
        """Bare 12 digits with no Luhn validity → aadhaar_bare fires (REVIEW in tagger)."""
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["123456789012"]]), "value")
        # aadhaar_bare should fire since it's 12 digits
        aadhaar_hits = [h for h in hits if h.pii_type == "AADHAAR"]
        assert aadhaar_hits, "bare 12-digit should produce at least an AADHAAR candidate"

    def test_luhn_valid_12digit_suppresses_aadhaar_bare(self):
        """A Luhn-valid 13-19 digit number should card_luhn; aadhaar_bare suppressed."""
        # 4111111111111111 is 16 digits, Luhn-valid
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["4111111111111111"]]), "value")
        assert any(h.pii_type == "CARD_NUMBER" for h in hits)
        # aadhaar_bare should NOT appear (Luhn wins)
        assert not any(h.pii_type == "AADHAAR" for h in hits)

    def test_91_prefix_12digit_phone_wins_primary(self):
        """91 + 10-digit mobile → phone_in fires; aadhaar_bare also fires as secondary."""
        value = "919876543210"  # 91 + 9876543210 (starts with 9)
        assert _has_91_prefix(value), "fixture must look like a 91-prefix phone"
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([[value]]), "value")
        pii_types = {h.pii_type for h in hits}
        assert "PHONE" in pii_types, "91-prefix 12-digit must flag PHONE"


# ── Phone detection ───────────────────────────────────────────────────────────

class TestPhone:
    def test_10digit_indian_mobile(self):
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["9000012345"]]), "value")
        assert any(h.pii_type == "PHONE" for h in hits)

    def test_plus91_prefix(self):
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["+919000012345"]]), "value")
        assert any(h.pii_type == "PHONE" for h in hits)

    def test_bare_91_prefix(self):
        """91 without + must be detected as a phone candidate."""
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["919000012345"]]), "value")
        assert any(h.pii_type == "PHONE" for h in hits)

    def test_91_prefix_helper(self):
        assert _has_91_prefix("+919876543210") is True
        assert _has_91_prefix("919876543210") is True
        assert _has_91_prefix("00919876543210") is True
        assert _has_91_prefix("9876543210") is False   # no prefix, still valid phone but helper is False
        assert _has_91_prefix("123456789012") is False  # random 12 digits

    def test_phone_in_free_text_one_hit(self):
        """One phone number in a free-text field flags the column immediately."""
        text_with_phone = "Please call me at 9000012345 for details"
        values = ["No contact info here"] * 50 + [text_with_phone]
        det = RegexDetector(_RULES)
        # free_text mode: min_count overridden to 1
        hits = det.scan_batches(iter([values]), "free_text")
        assert any(h.pii_type == "PHONE" for h in hits), (
            "Phone in free-text must flag column even with 1 hit in 51 values"
        )

    def test_phone_in_json_one_hit(self):
        """Phone found in JSON → flags column even as 1 hit."""
        import json
        json_val = json.dumps({"contact": "9000012345", "type": "mobile"})
        values = ['{"type": "none"}'] * 20 + [json_val]
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([values]), "json")
        assert any(h.pii_type == "PHONE" for h in hits), (
            "Phone in JSON must flag column with 1 hit"
        )


# ── Threshold / fail-closed ───────────────────────────────────────────────────

class TestFailClosed:
    def test_no_hits_no_safe_rule_is_review_not_non_sensitive(self):
        """A column with no hits and no safe rule → tagger returns REVIEW."""
        from pii_scanner.tagger import assign_tag
        tag, pii_types, conf = assign_tag(
            column="col_7",   # generic, meaningless name
            hits=[],
            rules={"safe_column_hints": [], "column_hints": [], "tag_priority": {}},
            safe_hint_matched=False,
        )
        assert tag == "REVIEW", (
            "Unknown column with no hits must be REVIEW, not NON_SENSITIVE"
        )

    def test_safe_hint_with_no_hits_is_non_sensitive(self):
        """A column matching a safe hint with zero hits → NON_SENSITIVE."""
        from pii_scanner.tagger import assign_tag
        tag, pii_types, conf = assign_tag(
            column="txn_status",
            hits=[],
            rules={},
            safe_hint_matched=True,  # caller confirmed safe hint matched
        )
        assert tag == "NON_SENSITIVE"

    def test_hits_below_min_count_in_structured_col_is_review(self):
        """Hits below min_count in a structured column → REVIEW, never NON_SENSITIVE."""
        # email detector: min_count=1, validated=False
        # 0 matches means no DetectorHit produced, so this tests the scan logic.
        # Simulate: 1 email hit in structured column with min_count=1 → PII_HIGH
        from pii_scanner.detectors.base import DetectorHit
        from pii_scanner.tagger import assign_tag
        # Build a hit with below_threshold_tag already applied (REVIEW)
        review_hit = DetectorHit(
            detector="email",
            pii_type="EMAIL",
            tag="REVIEW",          # applied by regex_detector when below threshold
            match_count=1,
            total_count=1000,
            validated=False,
            content_kind="value",
            evidence="1 match in 1000 values",
        )
        tag, _, _ = assign_tag("some_col", [review_hit], {}, safe_hint_matched=False)
        assert tag == "REVIEW"
        assert tag != "NON_SENSITIVE"

    def test_new_unknown_column_is_review(self):
        """A column added after rule authoring gets REVIEW, not NON_SENSITIVE."""
        from pii_scanner.detectors.column_hint import detect_column_hint, is_safe_column
        from pii_scanner.tagger import assign_tag

        rules = {"column_hints": [], "safe_column_hints": []}
        hint_hits = detect_column_hint("some_table", "mystery_col_xyz", rules)
        safe = is_safe_column("mystery_col_xyz", rules)
        # No value hits simulated
        tag, _, _ = assign_tag("mystery_col_xyz", hint_hits, rules, safe_hint_matched=safe)
        assert tag == "REVIEW", "New unknown column must default to REVIEW"


# ── Email detection ───────────────────────────────────────────────────────────

class TestEmail:
    def test_email_flagged(self):
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["user@saffronbank.example"]]), "value")
        assert any(h.pii_type == "EMAIL" for h in hits)

    def test_email_in_free_text(self):
        text = "Contact us at support@saffron.example for help"
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([[text]]), "free_text")
        assert any(h.pii_type == "EMAIL" for h in hits)


# ── IFSC detection ────────────────────────────────────────────────────────────

class TestIFSC:
    def test_ifsc_flagged(self):
        det = RegexDetector(_RULES)
        hits = det.scan_batches(iter([["SAFF0001234"]]), "value")
        assert any(h.pii_type == "IFSC" for h in hits)
