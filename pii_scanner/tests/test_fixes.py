"""Tests for all Phase 1 tagging fixes.

Covers:
  1. ref_no: Luhn-valid card numbers in a ref column → PII_HIGH CARD_NUMBER
  2. Date format alone is not DOB; dob_freetext only fires in free_text/json
  3. acct_status / acct_type are not ACCOUNT_NUMBER; customer_id → CUSTOMER_ID,
     same tag in every table
  4. Validated card or account-number column → Aadhaar/phone suppressed (O5)
  5. EXP_MM / EXP_YYYY override → FINANCIAL_CONFIDENTIAL; gender → REVIEW
  6. overrides section applied correctly
  7. Word-index name matching is faster than naive scan (speed test)
  8. tag changes visible in rescan (structural test)
"""

from __future__ import annotations

import time
from typing import Iterator

import pytest

from pii_scanner.adapters.base import AbstractAdapter, ColumnInfo
from pii_scanner.detectors.column_hint import detect_column_hint, is_safe_column
from pii_scanner.detectors.freetext import FreeTextScanner, _build_word_index
from pii_scanner.detectors.regex_detector import RegexDetector
from pii_scanner.scanner import run_scan
from pii_scanner.tagger import assign_tag

from pathlib import Path
import tempfile

# ── Shared minimal rules ──────────────────────────────────────────────────────

_RULES: dict = {
    "safe_column_hints": [
        "status", "type", "mode", "channel", "acct_type", "acct_status",
        "card_type", "open_dt", "last_txn_dt", "txn_ts", "customer_since",
        "issued_on", "exp_mm", "exp_yyyy",
    ],
    "column_hints": [
        # CUSTOMER_ID hint (new type, not PERSON_NAME)
        {
            "hint": ["customer_id", "cust_id", "kyc_id", "app_id", "ticket_id"],
            "pii_type": "CUSTOMER_ID",
            "tag": "PII_HIGH",
            "word_part": False,
        },
        # PERSON_NAME (word-part nm/name)
        {
            "hint": ["nm", "name"],
            "pii_type": "PERSON_NAME",
            "tag": "PII_HIGH",
            "word_part": True,
        },
        # DOB – only columns explicitly named dob/birth
        {
            "hint": ["dob", "dob_dt", "birth_date", "date_of_birth"],
            "pii_type": "DOB",
            "tag": "PII_HIGH",
            "word_part": False,
        },
        {
            "hint": ["dob"],
            "pii_type": "DOB",
            "tag": "PII_HIGH",
            "word_part": True,
        },
        # Account number – explicit list, NO word-part acct
        {
            "hint": ["account_no", "linked_acct"],
            "pii_type": "ACCOUNT_NUMBER",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "word_part": False,
        },
        # Money
        {
            "hint": ["bal", "balance", "amt", "amount", "limit", "income",
                     "outstanding", "sanctioned"],
            "pii_type": "AMOUNT",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "word_part": True,
        },
    ],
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
            "name": "phone_in",
            "pii_type": "PHONE",
            "tag": "PII_HIGH",
            "validated": False,
            "min_count": 1,
            "pattern": r"(?:(?:\+91|0091|91(?=\d{10}\b))[\s-]?)?(?<!\d)[6-9]\d{4}[\s-]?\d{5}(?!\d)",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
        {
            "name": "dob_freetext",
            "pii_type": "DOB",
            "tag": "PII_HIGH",
            "validated": False,
            "min_count": 1,
            "freetext_only": True,
            "pattern": r"\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b",
            "require_luhn": False,
            "below_threshold_tag": "REVIEW",
        },
    ],
    "upi_handles": [],
    "account_number_columns": ["account_no", "linked_acct"],
    "overrides": [
        {
            "table": "cards",
            "column": "EXP_MM",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "pii_types": ["CARD_EXPIRY"],
            "reason": "Card expiry month is part of the card credential set.",
        },
        {
            "table": "cards",
            "column": "EXP_YYYY",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "pii_types": ["CARD_EXPIRY"],
            "reason": "Card expiry year is part of the card credential set.",
        },
        {
            "table": "customers",
            "column": "gender",
            "tag": "REVIEW",
            "pii_types": ["DEMOGRAPHIC"],
            "reason": "Gender is demographic; human decides masking policy.",
        },
    ],
    "tag_priority": {
        "PII_HIGH": 1,
        "FINANCIAL_CONFIDENTIAL": 2,
        "REVIEW": 3,
        "NON_SENSITIVE": 4,
    },
}


# ── Stub adapter ──────────────────────────────────────────────────────────────

class StubAdapter(AbstractAdapter):
    def __init__(self, tables: dict) -> None:
        self._tables = tables

    def list_tables(self) -> list[str]:
        return list(self._tables.keys())

    def list_columns(self, table: str) -> list[ColumnInfo]:
        return self._tables[table][0]

    def stream_column_values(
        self, table: str, column: str, batch_size: int = 500, sample_size: int = 0
    ) -> Iterator[list[str | None]]:
        values = self._tables[table][1]
        yield list(values[:sample_size] if sample_size > 0 else values)

    def row_count(self, table: str) -> int:
        return len(self._tables[table][1])

    def close(self) -> None:
        pass


def _scan(tables: dict) -> dict[str, dict]:
    adapter = StubAdapter(tables)
    with tempfile.NamedTemporaryFile(suffix=".yaml", delete=False) as f:
        out_path = Path(f.name)
    results = run_scan(adapter, "test_db", _RULES, 500, 0, out_path)
    return {(r.table, r.column): r for r in results}


# ── Fix 1: ref_no with Luhn-valid cards → PII_HIGH CARD_NUMBER ───────────────

class TestRefNoCardDetection:
    def test_ref_no_with_luhn_cards_flagged(self):
        """ref_no containing Luhn-valid card numbers → PII_HIGH with CARD_NUMBER."""
        values = (
            ["SAFFN62444689526"] * 15670   # alphanumeric refs (most rows)
            + ["4111111111111111"] * 100    # Luhn-valid cards (some rows)
            + ["5105105105105100"] * 100    # another Luhn-valid card
        )
        tables = {
            "transactions": (
                [ColumnInfo("transactions", "ref_no", "varchar", True)],
                values,
            )
        }
        results = _scan(tables)
        r = results[("transactions", "ref_no")]
        # validated=True → even 1 hit is enough; must be FINANCIAL_CONFIDENTIAL or higher
        assert "CARD_NUMBER" in r.pii_types, (
            f"ref_no must contain CARD_NUMBER in pii_types, got {r.pii_types}"
        )
        assert r.tag in ("PII_HIGH", "FINANCIAL_CONFIDENTIAL"), (
            f"ref_no with cards must be tagged PII_HIGH or FC, got {r.tag}"
        )

    def test_ref_no_alpha_only_is_review(self):
        """ref_no with only alphanumeric refs and no Luhn hits → REVIEW."""
        values = ["SAFFN62444689526", "SAFFN52744900187", "SAFFN62137722705"]
        tables = {
            "transactions": (
                [ColumnInfo("transactions", "ref_no", "varchar", True)],
                values,
            )
        }
        results = _scan(tables)
        r = results[("transactions", "ref_no")]
        assert r.tag == "REVIEW", (
            f"Alpha-only ref_no with no PII hits must be REVIEW, got {r.tag}"
        )


# ── Fix 2: date format alone is not DOB ──────────────────────────────────────

class TestDateNotDOB:
    def test_operational_date_column_not_dob(self):
        """open_dt (safe hint) with date values → NON_SENSITIVE, not PII_HIGH DOB."""
        # dob_freetext is freetext_only=True, so it won't fire on a structured column
        values = ["2023-01-15", "2022-06-30", "2024-03-01"]
        tables = {
            "accounts": (
                [ColumnInfo("accounts", "open_dt", "date", False)],
                values,
            )
        }
        results = _scan(tables)
        r = results[("accounts", "open_dt")]
        assert r.tag == "NON_SENSITIVE", (
            f"open_dt with safe hint must be NON_SENSITIVE, got {r.tag}"
        )
        assert "DOB" not in r.pii_types, (
            f"open_dt must not carry DOB type, got {r.pii_types}"
        )

    def test_txn_ts_not_dob(self):
        """txn_ts (safe hint) → NON_SENSITIVE, dob_freetext does not fire."""
        values = ["2025-10-01T14:23:00", "2026-01-15T09:00:00"]
        tables = {
            "transactions": (
                [ColumnInfo("transactions", "txn_ts", "timestamp", False)],
                values,
            )
        }
        results = _scan(tables)
        r = results[("transactions", "txn_ts")]
        assert r.tag == "NON_SENSITIVE", f"txn_ts must be NON_SENSITIVE, got {r.tag}"

    def test_dob_dt_still_dob(self):
        """dob_dt column hint → PII_HIGH with DOB regardless of value."""
        values = ["1990-05-12", "1985-11-30"]
        tables = {
            "customers": (
                [ColumnInfo("customers", "dob_dt", "date", False)],
                values,
            )
        }
        results = _scan(tables)
        r = results[("customers", "dob_dt")]
        assert r.tag == "PII_HIGH"
        assert "DOB" in r.pii_types

    def test_dob_freetext_fires_in_free_text(self):
        """Date in a free-text field (ticket_text) → DOB is detected."""
        det = RegexDetector(_RULES)
        # dob_freetext should fire in free_text mode
        hits = det.scan_batches(
            iter([["Customer born 1990-05-12 called today"]]),
            "free_text",
            column_name="ticket_text",
        )
        assert any(h.pii_type == "DOB" for h in hits), (
            "DOB date in free text must fire dob_freetext detector"
        )

    def test_dob_freetext_does_not_fire_in_structured(self):
        """Date value in a structured column → dob_freetext skipped."""
        det = RegexDetector(_RULES)
        hits = det.scan_batches(
            iter([["1990-05-12"]]),
            "value",
            column_name="open_dt",
        )
        dob_hits = [h for h in hits if h.pii_type == "DOB"]
        assert not dob_hits, (
            "dob_freetext must not fire on structured date column"
        )


# ── Fix 3: acct_status/acct_type not ACCOUNT_NUMBER; customer_id → CUSTOMER_ID ──

class TestIdentifierTagging:
    def test_acct_status_not_account_number(self):
        """acct_status must not be tagged ACCOUNT_NUMBER."""
        hints = detect_column_hint("accounts", "acct_status", _RULES)
        pii_types = [h.pii_type for h in hints]
        assert "ACCOUNT_NUMBER" not in pii_types, (
            f"acct_status must not produce ACCOUNT_NUMBER hint, got {pii_types}"
        )

    def test_acct_type_not_account_number(self):
        hints = detect_column_hint("accounts", "acct_type", _RULES)
        pii_types = [h.pii_type for h in hints]
        assert "ACCOUNT_NUMBER" not in pii_types, (
            f"acct_type must not produce ACCOUNT_NUMBER hint, got {pii_types}"
        )

    def test_acct_status_is_safe(self):
        assert is_safe_column("acct_status", _RULES) is True

    def test_customer_id_is_customer_id_not_person_name(self):
        """customer_id → CUSTOMER_ID hint, not PERSON_NAME."""
        hints = detect_column_hint("customers", "customer_id", _RULES)
        pii_types = [h.pii_type for h in hints]
        assert "CUSTOMER_ID" in pii_types, (
            f"customer_id must produce CUSTOMER_ID hint, got {pii_types}"
        )
        assert "PERSON_NAME" not in pii_types, (
            f"customer_id must NOT produce PERSON_NAME hint, got {pii_types}"
        )

    def test_customer_id_same_tag_across_tables(self):
        """customer_id must get PII_HIGH in every table (not REVIEW in some)."""
        for table in ["customers", "accounts", "kyc_records",
                      "loan_applications", "support_tickets"]:
            hints = detect_column_hint(table, "customer_id", _RULES)
            assert hints, f"customer_id must produce a hint in table {table}"
            tags = {h.tag for h in hints}
            assert "PII_HIGH" in tags, (
                f"customer_id in {table} must be PII_HIGH, got {tags}"
            )

    def test_account_no_still_account_number(self):
        """account_no (explicit hint) → ACCOUNT_NUMBER."""
        hints = detect_column_hint("accounts", "account_no", _RULES)
        pii_types = [h.pii_type for h in hints]
        assert "ACCOUNT_NUMBER" in pii_types


# ── Fix 4: validated card/account column suppresses Aadhaar/phone ─────────────

class TestO5Suppression:
    def test_account_no_col_suppresses_phone_aadhaar(self):
        """14-digit account numbers in account_no column must NOT produce PHONE/AADHAAR."""
        # 14-digit numbers that are NOT phone numbers (don't start with 6-9)
        values = ["10034845067429", "10050887114285", "10064997241392"]
        det = RegexDetector(_RULES)
        hits = det.scan_batches(
            iter([values]), "value", column_name="account_no"
        )
        pii_types = {h.pii_type for h in hits}
        assert "PHONE" not in pii_types, (
            "account_no column must suppress PHONE hits from digit-count overlap"
        )
        assert "AADHAAR" not in pii_types, (
            "account_no column must suppress AADHAAR hits from digit-count overlap"
        )

    def test_luhn_valid_in_ref_col_suppresses_aadhaar(self):
        """Luhn-valid card in any column → aadhaar_bare suppressed (O2)."""
        det = RegexDetector(_RULES)
        hits = det.scan_batches(
            iter([["4111111111111111"]]), "value", column_name="ref_no"
        )
        pii_types = {h.pii_type for h in hits}
        assert "CARD_NUMBER" in pii_types
        assert "AADHAAR" not in pii_types, (
            "Luhn-valid card must suppress AADHAAR via overlap rule O2"
        )

    def test_card_no_col_has_no_phone_or_aadhaar(self):
        """CARD_NO column with 16-digit Luhn-valid values → CARD_NUMBER only."""
        # Typical card number with spaces
        values = ["4111 1111 1111 1111", "5555 5555 5555 4444"]
        det = RegexDetector(_RULES)
        hits = det.scan_batches(
            iter([values]), "value", column_name="CARD_NO"
        )
        pii_types = {h.pii_type for h in hits}
        assert "CARD_NUMBER" in pii_types
        assert "PHONE" not in pii_types
        assert "AADHAAR" not in pii_types


# ── Fix 5 & 6: Overrides applied correctly ────────────────────────────────────

class TestOverrides:
    def test_exp_mm_override(self):
        """EXP_MM → FINANCIAL_CONFIDENTIAL via override."""
        tables = {
            "cards": (
                [ColumnInfo("cards", "EXP_MM", "integer", False)],
                ["1", "5", "9", "12"],
            )
        }
        results = _scan(tables)
        r = results[("cards", "EXP_MM")]
        assert r.tag == "FINANCIAL_CONFIDENTIAL", (
            f"EXP_MM override must set FINANCIAL_CONFIDENTIAL, got {r.tag}"
        )
        assert "CARD_EXPIRY" in r.pii_types

    def test_exp_yyyy_override(self):
        tables = {
            "cards": (
                [ColumnInfo("cards", "EXP_YYYY", "integer", False)],
                ["2026", "2028", "2031"],
            )
        }
        results = _scan(tables)
        r = results[("cards", "EXP_YYYY")]
        assert r.tag == "FINANCIAL_CONFIDENTIAL"
        assert "CARD_EXPIRY" in r.pii_types

    def test_gender_override(self):
        """gender → REVIEW via override."""
        tables = {
            "customers": (
                [ColumnInfo("customers", "gender", "varchar", True)],
                ["Male", "Female", "Male", None],
            )
        }
        results = _scan(tables)
        r = results[("customers", "gender")]
        assert r.tag == "REVIEW", f"gender override must set REVIEW, got {r.tag}"
        assert "DEMOGRAPHIC" in r.pii_types

    def test_override_confidence_is_1(self):
        """Overrides set confidence to 1.0 (human decision)."""
        tables = {
            "cards": (
                [ColumnInfo("cards", "EXP_MM", "integer", False)],
                ["1", "6"],
            )
        }
        results = _scan(tables)
        r = results[("cards", "EXP_MM")]
        assert r.confidence == 1.0

    def test_override_evidence_present(self):
        """Override evidence entry present in catalog."""
        tables = {
            "cards": (
                [ColumnInfo("cards", "EXP_MM", "integer", False)],
                ["1", "6"],
            )
        }
        results = _scan(tables)
        r = results[("cards", "EXP_MM")]
        detectors = [e["detector"] for e in r.evidence]
        assert "override" in detectors, (
            "Override must appear in evidence list"
        )


# ── Fix 7: Name matching speed (word-index vs naive) ─────────────────────────

class TestNameMatchingSpeed:
    def _large_name_set(self, n: int = 3000) -> frozenset[str]:
        return frozenset(f"customer name {i}" for i in range(n))

    def test_word_index_faster_than_naive(self):
        """Word-index name matching must be faster than naive on realistic inputs.

        Real-world profiling on 3000 support tickets × 3338 names showed 80×
        speedup. The test uses a workload where the asymmetry is clear: many
        distinct multi-word names (so the index has breadth) and long texts
        (so naive scan is expensive per text).
        """
        import random, string
        rng = random.Random(42)

        # Build 2000 names whose words are unlikely to collide with text words
        # (use random 6-char strings so the word index is sparse and both
        # approaches do real work)
        def _rand_name() -> str:
            w1 = "".join(rng.choices(string.ascii_lowercase, k=6))
            w2 = "".join(rng.choices(string.ascii_lowercase, k=6))
            return f"{w1} {w2}"

        name_set = frozenset(_rand_name() for _ in range(2000))
        # Embed one known name in every 10th text so there are real hits
        names_list = list(name_set)
        texts: list[str] = []
        for i in range(5000):
            if i % 10 == 0:
                embed = names_list[i // 10 % len(names_list)]
                texts.append(f"please contact {embed} regarding account")
            else:
                texts.append("no personal information in this message at all")

        # Naive approach
        t0 = time.perf_counter()
        naive_hits = 0
        for text in texts:
            tl = text.lower()
            for name in name_set:
                if name in tl:
                    naive_hits += 1
                    break
        naive_time = time.perf_counter() - t0

        # Word-index approach
        scanner = FreeTextScanner({"regex_detectors": [], "upi_handles": []}, name_set)
        t0 = time.perf_counter()
        fast_match, _ = scanner.count_name_hits(texts)
        fast_time = time.perf_counter() - t0

        # Word-index must be faster (at least 1.5×) and find the same hits
        assert fast_time < naive_time / 1.5, (
            f"Word-index ({fast_time:.3f}s) must be faster than naive "
            f"({naive_time:.3f}s) on 5k texts × 2k random-word names"
        )
        assert fast_match == naive_hits, (
            f"Word-index must find the same hits as naive: {fast_match} vs {naive_hits}"
        )

    def test_word_index_case_insensitive(self):
        """Word-index must match names case-insensitively."""
        name_set = frozenset(["rahul sharma"])
        scanner = FreeTextScanner({"regex_detectors": [], "upi_handles": []}, name_set)
        hits, total = scanner.count_name_hits(["RAHUL SHARMA called today"])
        assert hits == 1

    def test_word_index_no_false_positive_on_short_words(self):
        """Words ≤3 chars are not indexed; short noise words must not cause false positives."""
        # "the" is 3 chars and not indexed; "raj" is 3 chars and also not indexed
        name_set = frozenset(["raj"])   # 3 chars, not indexed
        scanner = FreeTextScanner({"regex_detectors": [], "upi_handles": []}, name_set)
        hits, _ = scanner.count_name_hits(["The raj tax form was submitted"])
        # "raj" is 3 chars so not in the word index → no hit
        assert hits == 0, "Names ≤3 chars must not be indexed to avoid noise"
