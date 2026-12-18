"""Column-name hint detector.

Matches a column name against the hint lists in rules.yaml.  Two match
modes are supported:

  word_part=False  – the full lower-cased column name must be in the hint list.
  word_part=True   – the column name is split on ``_`` and each word is
                     checked; a match on any word fires the hint.

This detector produces a DetectorHit with ``match_count = 1`` and
``total_count = 1`` to indicate a structural (schema-level) finding.
"""

from __future__ import annotations

import logging
from typing import Any

from .base import DetectorHit

logger = logging.getLogger(__name__)


def _col_words(column_name: str) -> set[str]:
    """Return the lower-cased words in a column name, split on ``_``."""
    return {part for part in column_name.lower().split("_") if part}


def detect_column_hint(
    table: str,
    column: str,
    rules: dict[str, Any],
) -> list[DetectorHit]:
    """Return hits for every column-name hint that matches *column*.

    Args:
        table:  Table name (used only for logging).
        column: Column name as returned by the adapter.
        rules:  Loaded rules.yaml content.

    Returns:
        A list of DetectorHit objects (empty if no hint matches).
    """
    col_lower = column.lower()
    col_words = _col_words(column)
    hits: list[DetectorHit] = []

    for hint_rule in rules.get("column_hints", []):
        hint_list: list[str] = [h.lower() for h in hint_rule["hint"]]
        word_part: bool = hint_rule.get("word_part", False)
        pii_type: str = hint_rule["pii_type"]
        tag: str = hint_rule["tag"]

        matched = False
        if word_part:
            matched = bool(col_words & set(hint_list))
        else:
            matched = col_lower in hint_list

        if matched:
            hits.append(
                DetectorHit(
                    detector="column_hint",
                    pii_type=pii_type,
                    tag=tag,
                    match_count=1,
                    total_count=1,
                    validated=False,
                    content_kind="value",
                    evidence=f"column name '{column}' matched hint for {pii_type}",
                )
            )
            logger.debug("column_hint: %s.%s → %s (%s)", table, column, pii_type, tag)

    # Deduplicate: keep the first hit per pii_type (more specific hints come
    # before generic word-part hints in rules.yaml).
    seen: set[str] = set()
    deduped: list[DetectorHit] = []
    for h in hits:
        if h.pii_type not in seen:
            deduped.append(h)
            seen.add(h.pii_type)

    return deduped


def is_safe_column(column: str, rules: dict[str, Any]) -> bool:
    """Return True if *column* matches a safe-column hint in rules.yaml.

    A column is only tagged NON_SENSITIVE when this returns True AND the
    value scanner finds zero PII hits.
    """
    col_lower = column.lower()
    col_words = _col_words(column)
    for hint in rules.get("safe_column_hints", []):
        hint_lower = hint.lower()
        # Match whole name or any word part
        if col_lower == hint_lower or hint_lower in col_words:
            return True
    return False
