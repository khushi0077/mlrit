"""Free-text and JSON scanner.

For TEXT/JSONB/JSON columns this module:

1. Recursively unpacks JSON leaf strings.
2. Runs the same regex detectors as structured columns, but with the
   free_text / json threshold (any 1 hit is enough).
3. Checks for person names from the in-memory name set (case-insensitive)
   using a word-index for speed (O(words-in-text) instead of O(names×texts)).
   The name set is loaded once per scan run from known name columns and
   is NEVER written to disk, logs or the catalog.

Speed note:
  Naive substring search over 5,000 names × 100,000 texts is ~80× slower
  than the word-index approach used here.  The index maps every word that
  appears in any known name to the set of names containing that word.
  For each text we extract its lowercase words, intersect with the index,
  and confirm the full name is a substring — one dict lookup per word.

Limitations:
  - Only names present in the in-memory name set are detected.  Merchant
    names in narration, employer names in remarks, or names added after the
    scan will not be caught as PERSON_NAME; other PII types in the same
    field (phone, email) are still detected.
  - Non-Latin / Devanagari names are matched if they are in the name set
    (the word split uses a Unicode-aware regex), but script-specific
    patterns are not separately implemented.
"""

from __future__ import annotations

import json
import logging
import re
from collections import defaultdict
from typing import Any, Iterator

from .base import DetectorHit
from .regex_detector import RegexDetector

logger = logging.getLogger(__name__)

# Tokenise text into lowercase words, keeping Unicode combining marks (Indic scripts)
_WORD_RE = re.compile(r'(?:[^\W\d_]|[\u0300-\u036F\u0900-\u0DFF])+', re.UNICODE)


def _extract_json_strings(value: str) -> list[str]:
    """Recursively extract all leaf string values from a JSON-encoded value."""
    try:
        parsed = json.loads(value)
    except (json.JSONDecodeError, TypeError):
        return [value]

    results: list[str] = []

    def _recurse(obj: Any) -> None:
        if isinstance(obj, str):
            results.append(obj)
        elif isinstance(obj, dict):
            for v in obj.values():
                _recurse(v)
        elif isinstance(obj, list):
            for item in obj:
                _recurse(item)

    _recurse(parsed)
    return results


def _build_word_index(name_set: frozenset[str]) -> dict[str, list[str]]:
    """Build a word → [names containing that word] index.

    Only words longer than 3 characters are indexed to avoid common noise
    words ('mr', 'ms', 'dr', 'the', etc.) causing false positives.
    """
    idx: dict[str, list[str]] = defaultdict(list)
    for name in name_set:
        for word in _WORD_RE.findall(name):
            if len(word) > 3:
                idx[word].append(name)
    return dict(idx)


def has_known_name(text: str, word_index: dict[str, list[str]]) -> bool:
    """Return True iff *text* contains any full known name (word-boundary safe)."""
    if not word_index or not text:
        return False
    text_lower = text.lower()
    for word in set(_WORD_RE.findall(text_lower)):
        if word not in word_index:
            continue
        for name in word_index[word]:
            if re.search(rf'(?<![^\W\d_]){re.escape(name)}(?![^\W\d_])', text_lower):
                return True
    return False


class FreeTextScanner:
    """Scans free-text and JSON column values for PII."""

    def __init__(
        self,
        rules: dict[str, Any],
        name_set: frozenset[str],
    ) -> None:
        self._regex_detector = RegexDetector(rules)
        self._name_set = name_set
        # Build word index once; used in count_name_hits for fast lookups
        self._word_index: dict[str, list[str]] = _build_word_index(name_set)

    def scan(
        self,
        values_iter: Iterator[list[str | None]],
        is_json: bool,
    ) -> list[DetectorHit]:
        """Scan batches of free-text or JSON values (kept for API compatibility)."""
        content_kind = "json" if is_json else "free_text"

        def _expanded_batches() -> Iterator[list[str | None]]:
            for batch in values_iter:
                expanded: list[str | None] = []
                for v in batch:
                    if v is None:
                        continue
                    if is_json:
                        expanded.extend(_extract_json_strings(v))
                    else:
                        expanded.append(v)
                if expanded:
                    yield expanded

        return self._regex_detector.scan_batches(_expanded_batches(), content_kind)

    def count_name_hits(
        self,
        leaf_strings: list[str],
    ) -> tuple[int, int]:
        """Count how many strings contain a known name (case-insensitive).

        Uses the word index: for each text, extract words, look them up in
        the index, then confirm the full name is a substring.  This is
        O(words-per-text × avg-names-per-word) rather than O(N×M).

        Returns:
            (match_count, total_count)
        """
        if not self._word_index:
            return 0, len(leaf_strings)

        total = len(leaf_strings)
        matches = sum(1 for text in leaf_strings if has_known_name(text, self._word_index))
        return matches, total
