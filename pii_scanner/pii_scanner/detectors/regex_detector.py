"""Regex-based value detector with overlap disambiguation.

Threshold policy (fail-closed):
  - validated detectors: even 1 hit flags the column.
  - pattern detectors in free-text / JSON: even 1 hit flags the column.
  - pattern detectors in structured columns: any hit → flag; below min_count → REVIEW.
  - freetext_only detectors (e.g. dob_freetext): skipped for structured columns.
  - overlap O5: once a column is a known account-number column or a value is
    Luhn-valid, secondary AADHAAR/PHONE hits from digit-count coincidence are
    suppressed so they do not pollute the pii_types list.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from .base import DetectorHit
from .luhn import luhn_check

logger = logging.getLogger(__name__)

_compiled_cache: dict[int, dict[str, re.Pattern[str]]] = {}


def _get_patterns(rules: dict[str, Any]) -> dict[str, re.Pattern[str]]:
    key = id(rules)
    if key not in _compiled_cache:
        _compiled_cache[key] = {
            det["name"]: re.compile(det["pattern"])
            for det in rules.get("regex_detectors", [])
        }
    return _compiled_cache[key]


# ── overlap helpers ───────────────────────────────────────────────────────────

def _strip_separators(value: str) -> str:
    return re.sub(r"[ \-]", "", value)


def _has_91_prefix(value: str) -> bool:
    """True if value looks like a phone with 91 / +91 / 0091 prefix."""
    stripped = _strip_separators(value)
    return bool(re.fullmatch(r'(?:\+?91|0091)[6-9]\d{9}', stripped))


def _is_aadhaar_grouped(value: str) -> bool:
    return bool(re.fullmatch(r'\d{4}[ \-]\d{4}[ \-]\d{4}', value.strip()))


def _has_upi_handle(value: str, upi_handles: list[str]) -> bool:
    if "@" not in value:
        return False
    handle = value.split("@")[-1].lower()
    return handle in {h.lower() for h in upi_handles}


# ── per-value overlap resolver ────────────────────────────────────────────────

def _resolve_overlaps(
    value: str,
    raw_matches: dict[str, bool],
    rules: dict[str, Any],
    is_account_col: bool = False,
) -> dict[str, bool]:
    """Apply overlap rules; return corrected match dict.

    is_account_col: True when the column is in account_number_columns (rule O5).
    """
    upi_handles: list[str] = rules.get("upi_handles", [])

    # O2: Luhn-valid card → suppress aadhaar_bare; and if the whole value is
    # a single card number (not mixed free text), suppress digit-coincident AADHAAR/PHONE.
    if raw_matches.get("card_luhn"):
        raw_matches.pop("aadhaar_bare", None)
        if _strip_separators(value.strip()).isdigit():
            raw_matches.pop("aadhaar", None)
            raw_matches.pop("phone_in", None)
            raw_matches.pop("phone_us", None)

    # O3: grouped Aadhaar → suppress bare match (redundant with O3 grouped)
    if raw_matches.get("aadhaar") and _is_aadhaar_grouped(value):
        raw_matches.pop("aadhaar_bare", None)

    # O5: known account-number column → suppress secondary AADHAAR/PHONE
    # (14-digit account numbers match the phone/Aadhaar pattern by digit count)
    if is_account_col and not raw_matches.get("card_luhn"):
        raw_matches.pop("aadhaar_bare", None)
        raw_matches.pop("aadhaar", None)
        raw_matches.pop("phone_in", None)
        raw_matches.pop("phone_us", None)

    # O6: @ but no UPI handle → email wins
    if raw_matches.get("upi") and not _has_upi_handle(value, upi_handles):
        raw_matches.pop("upi", None)

    return raw_matches


# ── main entry point ──────────────────────────────────────────────────────────

class RegexDetector:
    """Applies all regex rules to batches of values for one column."""

    def __init__(self, rules: dict[str, Any]) -> None:
        self._rules = rules
        self._detectors: list[dict[str, Any]] = rules.get("regex_detectors", [])
        self._patterns = _get_patterns(rules)
        # Pre-compute set of account-number column names (lowercase) for O5
        self._account_cols: set[str] = {
            c.lower() for c in rules.get("account_number_columns", [])
        }

    def scan_batches(
        self,
        values_iter,
        content_kind: str,    # "value" | "free_text" | "json"
        column_name: str = "",
    ) -> list[DetectorHit]:
        """Consume *values_iter* and return one DetectorHit per firing detector.

        Args:
            values_iter:  Iterator of batches (lists) of string values.
            content_kind: "value" for structured columns, "free_text" or "json"
                          for free-text / JSONB columns.
            column_name:  Used for O5 account-column suppression.
        """
        is_account_col = column_name.lower() in self._account_cols
        is_freetext = content_kind in ("free_text", "json")

        counts: dict[str, list[int]] = {d["name"]: [0, 0] for d in self._detectors}

        for batch in values_iter:
            for raw_value in batch:
                if raw_value is None:
                    continue
                value = str(raw_value)

                raw_matches: dict[str, bool] = {}
                for det in self._detectors:
                    name = det["name"]

                    # freetext_only detectors are skipped for structured columns
                    if det.get("freetext_only") and not is_freetext:
                        continue

                    pattern = self._patterns[name]
                    counts[name][1] += 1

                    if not pattern.search(value):
                        continue

                    if det.get("require_luhn"):
                        candidates = re.findall(r'\b(?:\d[ -]?){12,18}\d\b', value)
                        if not any(luhn_check(_strip_separators(c)) for c in candidates):
                            continue

                    raw_matches[name] = True

                if raw_matches:
                    resolved = _resolve_overlaps(
                        value, raw_matches, self._rules, is_account_col
                    )
                    for matched_name in resolved:
                        counts[matched_name][0] += 1

        hits: list[DetectorHit] = []
        for det in self._detectors:
            name = det["name"]
            match_count, total_count = counts[name]
            if match_count == 0:
                continue

            validated: bool = det.get("validated", False)
            min_count: int = det.get("min_count", 1)
            pii_type: str = det["pii_type"]
            base_tag: str = det["tag"]
            below_tag: str = det.get("below_threshold_tag", "REVIEW")

            if is_freetext:
                assigned_tag = base_tag
            elif validated or match_count >= min_count:
                assigned_tag = base_tag
            else:
                assigned_tag = "REVIEW"

            rate = match_count / total_count if total_count > 0 else 0.0
            hits.append(
                DetectorHit(
                    detector=name,
                    pii_type=pii_type,
                    tag=assigned_tag,
                    match_count=match_count,
                    total_count=total_count,
                    validated=validated,
                    content_kind=content_kind,
                    evidence=(
                        f"detector={name} matched {match_count}/{total_count} "
                        f"values ({rate:.1%})"
                    ),
                )
            )
            logger.debug(
                "regex_detector: %s col=%s matched %d/%d (%.1f%%) → %s",
                name, column_name, match_count, total_count, rate * 100, assigned_tag,
            )

        return hits
