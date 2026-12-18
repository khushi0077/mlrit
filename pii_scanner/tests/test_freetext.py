"""Tests for free-text and JSON scanning."""

import json

import pytest

from pii_scanner.detectors.freetext import FreeTextScanner, _extract_json_strings

_RULES: dict = {
    "regex_detectors": [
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
            "name": "card_luhn",
            "pii_type": "CARD_NUMBER",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "validated": True,
            "min_count": 1,
            "pattern": r"\b(?:\d[ -]?){12,18}\d\b",
            "require_luhn": True,
            "below_threshold_tag": "REVIEW",
        },
    ],
    "upi_handles": ["saffronupi", "paytm"],
}

_NAME_SET = frozenset(["rahul sharma", "priya patel", "john doe"])


# ── JSON unpacking ────────────────────────────────────────────────────────────

class TestJSONUnpacking:
    def test_flat_json(self):
        val = json.dumps({"name": "rahul sharma", "pan": "ABCDE0000F"})
        strings = _extract_json_strings(val)
        assert "rahul sharma" in strings
        assert "ABCDE0000F" in strings

    def test_nested_json(self):
        val = json.dumps({"contact": {"phone": "9000012345", "email": "x@y.example"}})
        strings = _extract_json_strings(val)
        assert "9000012345" in strings
        assert "x@y.example" in strings

    def test_json_array(self):
        val = json.dumps({"tags": ["kyc", "verified"], "pan": "ABCDE0000F"})
        strings = _extract_json_strings(val)
        assert "ABCDE0000F" in strings

    def test_non_json_returned_as_is(self):
        plain = "Hello, my name is Rahul"
        strings = _extract_json_strings(plain)
        assert strings == [plain]

    def test_numbers_not_included(self):
        val = json.dumps({"amount": 5000, "name": "test"})
        strings = _extract_json_strings(val)
        # 5000 is a number, not a string leaf
        assert all(isinstance(s, str) for s in strings)
        assert "test" in strings


# ── Free-text PII detection ───────────────────────────────────────────────────

class TestFreeTextScanning:
    def _scanner(self):
        return FreeTextScanner(_RULES, _NAME_SET)

    def test_phone_in_text_flagged(self):
        texts = ["Call me at 9000012345 urgently"]
        scanner = self._scanner()
        hits = scanner.scan(iter([texts]), is_json=False)
        assert any(h.pii_type == "PHONE" for h in hits)

    def test_pan_in_text_flagged(self):
        texts = ["My PAN is ABCDE0000F please update"]
        scanner = self._scanner()
        hits = scanner.scan(iter([texts]), is_json=False)
        assert any(h.pii_type == "PAN" for h in hits)

    def test_aadhaar_grouped_in_text(self):
        texts = ["Aadhaar: 1234 5678 9012 is linked"]
        scanner = self._scanner()
        hits = scanner.scan(iter([texts]), is_json=False)
        assert any(h.pii_type == "AADHAAR" for h in hits)

    def test_multiple_pii_types_all_listed(self):
        """Free-text with phone + email gets both types listed and strictest tag."""
        texts = ["Reach me at 9000012345 or foo@bar.example"]
        scanner = self._scanner()
        hits = scanner.scan(iter([texts]), is_json=False)
        pii_types = {h.pii_type for h in hits}
        assert "PHONE" in pii_types
        assert "EMAIL" in pii_types

    def test_strictest_tag_wins_in_freetext(self):
        """PII_HIGH beats FINANCIAL_CONFIDENTIAL when both present."""
        from pii_scanner.tagger import assign_tag
        from pii_scanner.detectors.base import DetectorHit

        hits = [
            DetectorHit("phone_in", "PHONE", "PII_HIGH", 1, 1, False, "free_text", ""),
            DetectorHit("card_luhn", "CARD_NUMBER", "FINANCIAL_CONFIDENTIAL", 1, 1, True, "free_text", ""),
        ]
        tag, pii_types, _ = assign_tag("ticket_text", hits, {}, safe_hint_matched=False)
        assert tag == "PII_HIGH"
        assert "PHONE" in pii_types
        assert "CARD_NUMBER" in pii_types

    def test_name_in_text_detected(self):
        """Known name in a text field triggers PERSON_NAME via count_name_hits."""
        texts = ["Customer rahul sharma called regarding his account."]
        scanner = self._scanner()
        name_match, name_total = scanner.count_name_hits(texts)
        assert name_match > 0, (
            "Known name in free text must be found by count_name_hits"
        )
        assert name_total == 1

    def test_case_insensitive_name_match(self):
        """Name matching is case-insensitive."""
        scanner = self._scanner()
        texts = ["RAHUL SHARMA visited the branch today."]
        name_match, name_total = scanner.count_name_hits(texts)
        assert name_match > 0, "Case-insensitive name match should fire for RAHUL SHARMA"

    def test_phone_one_hit_in_mostly_clean_freetext(self):
        """Phone appearing in 1 of 50 notes flags the column (no threshold bar)."""
        texts = ["No PII here, just a complaint about the app"] * 49
        texts.append("Please call 9000012345 to follow up")
        scanner = self._scanner()
        hits = scanner.scan(iter([texts]), is_json=False)
        assert any(h.pii_type == "PHONE" for h in hits), (
            "One phone hit in 50 free-text values must flag the column"
        )


# ── JSON column scanning ──────────────────────────────────────────────────────

class TestJSONColumnScanning:
    def test_pii_inside_json_flagged(self):
        json_val = json.dumps({"kyc": {"pan": "ABCDE0000F", "verified": True}})
        scanner = FreeTextScanner(_RULES, frozenset())
        hits = scanner.scan(iter([[json_val]]), is_json=True)
        assert any(h.pii_type == "PAN" for h in hits)

    def test_nested_phone_in_json(self):
        json_val = json.dumps({"contacts": [{"mobile": "9000012345"}]})
        scanner = FreeTextScanner(_RULES, frozenset())
        hits = scanner.scan(iter([[json_val]]), is_json=True)
        assert any(h.pii_type == "PHONE" for h in hits)

    def test_content_kind_is_json(self):
        json_val = json.dumps({"pan": "ABCDE0000F"})
        scanner = FreeTextScanner(_RULES, frozenset())
        hits = scanner.scan(iter([[json_val]]), is_json=True)
        assert any(h.content_kind == "json" for h in hits)
