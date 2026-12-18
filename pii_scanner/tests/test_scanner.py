"""Integration-style tests using a stub adapter – no live database needed.

Tests:
  - PII under a meaningless column name (detected by value, not hint)
  - Column hint for money fields (word-part match)
  - Rare card among clean rows still flags
  - New unknown column → REVIEW
  - Known-safe column with no PII → NON_SENSITIVE
"""

from __future__ import annotations

from typing import Iterator

import pytest

from pii_scanner.adapters.base import AbstractAdapter, ColumnInfo
from pii_scanner.scanner import run_scan
from pathlib import Path
import tempfile


# ── Minimal rules for scanner integration tests ───────────────────────────────

_RULES: dict = {
    "safe_column_hints": ["status", "type", "channel", "mode"],
    "column_hints": [
        {
            "hint": ["card_no", "card_number"],
            "pii_type": "CARD_NUMBER",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "word_part": False,
        },
        {
            "hint": ["bal", "balance", "amt", "amount", "limit", "income", "outstanding"],
            "pii_type": "BALANCE",
            "tag": "FINANCIAL_CONFIDENTIAL",
            "word_part": True,
        },
        {
            "hint": ["nm", "name"],
            "pii_type": "PERSON_NAME",
            "tag": "PII_HIGH",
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
    ],
    "upi_handles": [],
    "tag_priority": {
        "PII_HIGH": 1,
        "FINANCIAL_CONFIDENTIAL": 2,
        "REVIEW": 3,
        "NON_SENSITIVE": 4,
    },
}


# ── Stub adapter ──────────────────────────────────────────────────────────────

class StubAdapter(AbstractAdapter):
    """In-memory adapter for unit tests."""

    def __init__(self, tables: dict[str, tuple[list[ColumnInfo], list[str]]]) -> None:
        # tables: { table_name: (columns, values_for_first_col) }
        # For simplicity each table has one column in this stub.
        self._tables = tables

    def list_tables(self) -> list[str]:
        return list(self._tables.keys())

    def list_columns(self, table: str) -> list[ColumnInfo]:
        return self._tables[table][0]

    def stream_column_values(
        self, table: str, column: str, batch_size: int = 500, sample_size: int = 0
    ) -> Iterator[list[str | None]]:
        values = self._tables[table][1]
        if sample_size > 0:
            values = values[:sample_size]
        # Yield in one batch for simplicity
        yield list(values)

    def row_count(self, table: str) -> int:
        return len(self._tables[table][1])

    def close(self) -> None:
        pass


# ── Helper to run scan and get results indexed by column ─────────────────────

def _scan(tables: dict) -> dict[str, dict]:
    """Run scan on a StubAdapter and return results keyed by column name."""
    adapter = StubAdapter(tables)
    with tempfile.NamedTemporaryFile(suffix=".yaml", delete=False) as f:
        out_path = Path(f.name)
    results = run_scan(adapter, "test_db", _RULES, 500, 0, out_path)
    return {r.column: r for r in results}


# ── Tests ─────────────────────────────────────────────────────────────────────

class TestMeaninglessColumnName:
    def test_pan_under_meaningless_name_detected(self):
        """PAN value in a column named 'col_7' must be flagged even with no hint."""
        tables = {
            "loan_applications": (
                [ColumnInfo("loan_applications", "col_7", "varchar", True)],
                ["JUNKVAL001", "ABCDE0000F", "JUNKVAL002"],  # one PAN
            )
        }
        results = _scan(tables)
        assert "col_7" in results
        r = results["col_7"]
        assert r.tag in ("PII_HIGH", "REVIEW"), (
            "PAN found under meaningless column should be PII_HIGH (or REVIEW if ambiguous)"
        )
        # validated=True means even 1 hit should give PII_HIGH
        assert r.tag == "PII_HIGH", (
            f"Validated PAN hit must produce PII_HIGH, got {r.tag}"
        )


class TestMoneyWordPartHints:
    def test_curr_bal_flagged_as_financial(self):
        """'curr_bal' contains 'bal' → FINANCIAL_CONFIDENTIAL via word-part hint."""
        tables = {
            "accounts": (
                [ColumnInfo("accounts", "curr_bal", "numeric", False)],
                ["13652.30", "5000.00", "0.00"],
            )
        }
        results = _scan(tables)
        r = results["curr_bal"]
        assert r.tag == "FINANCIAL_CONFIDENTIAL"
        assert "BALANCE" in r.pii_types

    def test_amt_requested_inr_flagged(self):
        """'amt_requested_inr' contains 'amt' → FINANCIAL_CONFIDENTIAL."""
        tables = {
            "loans": (
                [ColumnInfo("loans", "amt_requested_inr", "numeric", False)],
                ["500000.00", "250000.00"],
            )
        }
        results = _scan(tables)
        r = results["amt_requested_inr"]
        assert r.tag == "FINANCIAL_CONFIDENTIAL"

    def test_od_limit_inr_flagged(self):
        """'od_limit_inr' contains 'limit' → FINANCIAL_CONFIDENTIAL."""
        tables = {
            "accounts": (
                [ColumnInfo("accounts", "od_limit_inr", "numeric", True)],
                ["10000.00", None, "5000.00"],
            )
        }
        results = _scan(tables)
        r = results["od_limit_inr"]
        assert r.tag == "FINANCIAL_CONFIDENTIAL"


class TestRareCardAmongCleanRows:
    def test_one_card_in_hundred_clean_rows(self):
        """One Luhn-valid card in 99 non-PII values must still flag the column."""
        values = ["SAFE_REF_VALUE_001"] * 99 + ["4111111111111111"]
        tables = {
            "some_table": (
                [ColumnInfo("some_table", "reference_field", "varchar", True)],
                values,
            )
        }
        results = _scan(tables)
        r = results["reference_field"]
        assert r.tag in ("FINANCIAL_CONFIDENTIAL", "PII_HIGH"), (
            f"Rare card must flag column; got {r.tag}"
        )
        assert "CARD_NUMBER" in r.pii_types


class TestNewUnknownColumn:
    def test_unknown_column_no_hits_is_review(self):
        """An entirely new column with no hits and no safe/PII hint → REVIEW."""
        tables = {
            "some_table": (
                [ColumnInfo("some_table", "xyzzy_field_42", "varchar", True)],
                ["foo", "bar", "baz"],
            )
        }
        results = _scan(tables)
        r = results["xyzzy_field_42"]
        assert r.tag == "REVIEW", (
            f"Unknown column with no hits must be REVIEW, got {r.tag}"
        )

    def test_unknown_column_with_pii_values_is_flagged(self):
        """New column with no hint but containing PAN → PII_HIGH."""
        tables = {
            "some_table": (
                [ColumnInfo("some_table", "xyzzy_field_42", "varchar", True)],
                ["foo", "ABCDE0000F", "baz"],
            )
        }
        results = _scan(tables)
        r = results["xyzzy_field_42"]
        assert r.tag == "PII_HIGH"


class TestSafeColumn:
    def test_known_safe_column_with_no_pii_values(self):
        """Column matching safe hint and containing only safe values → NON_SENSITIVE."""
        tables = {
            "transactions": (
                [ColumnInfo("transactions", "txn_status", "varchar", False)],
                ["SUCCESS", "FAILED", "PENDING", "SUCCESS"],
            )
        }
        results = _scan(tables)
        r = results["txn_status"]
        assert r.tag == "NON_SENSITIVE", (
            f"Safe column with no PII must be NON_SENSITIVE, got {r.tag}"
        )
