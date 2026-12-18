"""Tag assignment – fail-closed, strictest-tag wins.

Rules:
  1. NON_SENSITIVE only when:
       (a) a safe hint positively identifies the column, AND
       (b) zero DetectorHits were produced by any detector.
  2. Any validated hit (card, PAN, SSN, Aadhaar grouped) → PII_HIGH or
     FINANCIAL_CONFIDENTIAL regardless of match rate (count ≥ 1 is enough).
  3. Hits below the structured-column threshold → REVIEW, never NON_SENSITIVE.
  4. Free-text columns: strictest tag across all PII types found; list all.
  5. Unknown column (no hint, no value hit, no safe rule) → REVIEW.
  6. Tag priority: PII_HIGH > FINANCIAL_CONFIDENTIAL > REVIEW > NON_SENSITIVE.
"""

from __future__ import annotations

from typing import Any

from .detectors.base import DetectorHit
from .detectors.column_hint import is_safe_column

_PRIORITY: dict[str, int] = {
    "PII_HIGH": 1,
    "FINANCIAL_CONFIDENTIAL": 2,
    "REVIEW": 3,
    "NON_SENSITIVE": 4,
}

VALID_TAGS = frozenset(_PRIORITY.keys())


def _strictest(tag_a: str, tag_b: str) -> str:
    """Return the tag with the lower (stricter) priority number."""
    return tag_a if _PRIORITY[tag_a] <= _PRIORITY[tag_b] else tag_b


def assign_tag(
    column: str,
    hits: list[DetectorHit],
    rules: dict[str, Any],
    safe_hint_matched: bool,
) -> tuple[str, list[str], float]:
    """Compute the final tag, PII type list, and overall confidence.

    Args:
        column:            Column name (for context).
        hits:              All DetectorHit objects from every detector.
        rules:             Loaded rules.yaml (for tag_priority reference).
        safe_hint_matched: True if column_hint.is_safe_column() returned True.

    Returns:
        (tag, pii_types, confidence)
        - tag:        One of the four allowed tags.
        - pii_types:  Deduplicated list of all PII types found.
        - confidence: Float 0–1; heuristic based on evidence.
    """
    if not hits:
        # No detector fired at all.
        if safe_hint_matched:
            return "NON_SENSITIVE", [], 0.9
        else:
            # Unknown column, no evidence either way → REVIEW (fail-closed).
            return "REVIEW", [], 0.4

    # Collect all PII types and compute the strictest tag across all hits.
    pii_types: list[str] = []
    seen_types: set[str] = set()
    final_tag = "NON_SENSITIVE"  # start at least strict; tighten below

    for hit in hits:
        final_tag = _strictest(final_tag, hit.tag)
        if hit.pii_type not in seen_types:
            pii_types.append(hit.pii_type)
            seen_types.add(hit.pii_type)

    # Confidence heuristic
    confidence = _compute_confidence(hits, safe_hint_matched)

    return final_tag, pii_types, confidence


def _compute_confidence(
    hits: list[DetectorHit],
    safe_hint_matched: bool,
) -> float:
    """Heuristic confidence score for the final tag assignment.

    - Column hint alone:          0.70
    - Validated regex (1 hit):    0.90
    - Regex match rate ≥ 50%:     0.95
    - Regex match rate ≥ 10%:     0.80
    - Regex match rate < 10%:     0.60
    - Both hint and regex agree:  add 0.05 (capped at 0.99)
    - REVIEW tag due to ambiguity: 0.50
    """
    has_hint = any(h.detector == "column_hint" for h in hits)
    has_validated = any(h.validated and h.match_count > 0 for h in hits)
    value_hits = [h for h in hits if h.detector != "column_hint" and h.match_count > 0]

    if has_validated:
        base = 0.90
    elif value_hits:
        max_rate = max(h.match_rate for h in value_hits)
        if max_rate >= 0.5:
            base = 0.95
        elif max_rate >= 0.1:
            base = 0.80
        else:
            base = 0.60
    elif has_hint:
        base = 0.70
    else:
        base = 0.50

    if has_hint and value_hits:
        base = min(base + 0.05, 0.99)

    return round(base, 2)
