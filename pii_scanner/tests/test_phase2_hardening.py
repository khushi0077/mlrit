"""Phase 2 hardening unit tests (no live database required).

Covers:
  - secret redaction helper used by apply/remove (key + passwords)
  - dry-run output never contains secrets (module-level pure check)
  - labelled corpus cross-check passes with zero mismatches
  - scanner classifies TEXT as free text and VARCHAR as structured values
  - SUPPORT mask table covers SSN, DOB, UPI, PHONE (incl. +91), and omits
    PERSON_NAME (redact-whole-field fallback handles names)
"""

from __future__ import annotations

import re

import pytest
import yaml

from pii_scanner.masking.apply import _secrets, redact_secrets
from pii_scanner.masking.freetext_mask import (
    CORPUS,
    SQL_MASKABLE_TYPES,
    _SUPPORT_MASKS,
    residual_types_in,
    validate_patterns,
)


def _rules() -> dict:
    from pathlib import Path
    return yaml.safe_load((Path(__file__).parent.parent / "rules.yaml").read_text())


class TestSecretRedaction:
    def test_redacts_key_and_passwords(self):
        secrets = ["abcdef1234567890abcdef1234567890", "s3cret_password"]
        stmt = (
            "INSERT INTO t VALUES ('abcdef1234567890abcdef1234567890'); "
            "CREATE USER u WITH PASSWORD 's3cret_password'"
        )
        out = redact_secrets(stmt, secrets)
        assert "abcdef1234567890" not in out
        assert "s3cret_password" not in out
        assert "***REDACTED***" in out

    def test_secrets_helper_collects_long_values_only(self):
        settings = {
            "hmac_key": "0123456789abcdef" * 4,
            "pg_password": "saffron_local_only",
            "mysql_password": "",
            "mysql_root_password": "root_local_only",
            "role_admin_password": "x",           # too short → ignored
            "role_support_password": "",
            "role_analyst_password": "analyst_demo_pass",
        }
        secrets = _secrets(settings)
        assert settings["hmac_key"] in secrets
        assert "saffron_local_only" in secrets
        assert "analyst_demo_pass" in secrets
        assert "x" not in secrets

    def test_dry_run_statement_template_is_redacted(self):
        """The dry-run path routes every statement through redact_secrets."""
        # Structural check: the redaction function exists in the same module
        # that prints dry-run lines, and the printer calls it (source check).
        import inspect
        from pii_scanner.masking import apply as apply_mod
        src = inspect.getsource(apply_mod)
        assert "DRY-RUN" in src
        assert "redact_secrets(stmt, secrets)" in src
        # And the failure-logging path redacts too.
        assert "redact_secrets(stmt[:120], secrets)" in src


class TestCorpusCrossCheck:
    def test_zero_mismatches(self):
        problems = validate_patterns(_rules())
        assert problems == [], "pattern bugs must be fixed, not the corpus:\n" + "\n".join(problems)

    def test_corpus_labels_agree_with_detectors(self):
        for raw, types in CORPUS:
            detected = set(residual_types_in(raw))
            for t in types:
                assert t in detected, f"corpus value {raw!r} labelled {t} but detector misses it"

    def test_plain_text_corpus_rows_are_labelled_clean(self):
        clean = [raw for raw, types in CORPUS if not types]
        assert clean, "corpus must contain non-PII rows"
        for raw in clean:
            assert residual_types_in(raw) == []

    def test_phone_corpus_covers_plus91_variants(self):
        phone_rows = [raw for raw, types in CORPUS if "PHONE" in types]
        assert any("+91" in r for r in phone_rows), "corpus must include +91 phones"
        assert any(re.search(r"\b91\d{10}\b", r) for r in phone_rows), (
            "corpus must include bare-91 phones"
        )

    def test_mask_table_covers_ssn_dob_upi(self):
        for t in ("SSN", "DOB", "UPI_ID", "PHONE", "AADHAAR", "PAN",
                  "CARD_NUMBER", "EMAIL", "IFSC"):
            assert t in SQL_MASKABLE_TYPES, f"free-text mask missing {t}"

    def test_person_name_not_sql_maskable(self):
        """Names cannot be masked safely in SQL; generators redact whole fields."""
        assert "PERSON_NAME" not in SQL_MASKABLE_TYPES
        assert "PERSON_NAME" not in _SUPPORT_MASKS

    def test_mysql_phone_pattern_escapes_plus(self):
        assert "\\+91" in _SUPPORT_MASKS["PHONE"]["mysql"], (
            "MySQL phone pattern must escape the + in (+91"
        )
        assert "\\+91" in _SUPPORT_MASKS["PHONE"]["pg"]


class TestContentKindClassification:
    def test_varchar_is_structured_and_text_is_freetext(self):
        from pii_scanner.adapters.base import ColumnInfo
        from pii_scanner.scanner import _is_freetext, _is_json
        varchar = ColumnInfo("t", "c", "character varying", True)
        mysql_varchar = ColumnInfo("t", "c", "varchar", True)
        text = ColumnInfo("t", "c", "text", True)
        mysql_text = ColumnInfo("t", "c", "mediumtext", True)
        jsonb = ColumnInfo("t", "c", "jsonb", True)
        assert not _is_freetext(varchar)
        assert not _is_freetext(mysql_varchar)
        assert _is_freetext(text)
        assert _is_freetext(mysql_text)
        assert _is_json(jsonb)
