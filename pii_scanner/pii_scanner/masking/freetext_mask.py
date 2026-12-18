"""Free-text masking SQL builder.

Builds REGEXP_REPLACE chains that mask individual PII types within a text
field, for the Support role.  Analyst free text is redacted wholesale.

Coverage (Support, in place):
  CARD_NUMBER, PAN, AADHAAR (grouped), SSN, PHONE (incl. +91 / 91 / 0091),
  EMAIL, UPI_ID, DOB (date strings reduced to the year), IFSC.
PERSON_NAME cannot be masked safely in SQL (the 5k-name set cannot be
embedded as a regex); columns whose detected types include PERSON_NAME are
redacted whole by the generators instead — see policy.py / generators.

Dialect notes
-------------
PostgreSQL uses POSIX-ERE regexp_replace(col, pat, rep, 'g').
MySQL 8.0 uses ICU REGEXP_REPLACE(col, pat, rep) — global by default.
Both dialects are exercised against the labelled corpus below, and the
real generated SQL expressions are executed against live databases in
tests/test_masking.py (pattern cross-check tests).  Fixtures are never
weakened: a corpus mismatch is a bug in the patterns.
"""

from __future__ import annotations

import re
from typing import Any

# Replacement backreferences differ: PG "\1", MySQL "$1".
_SUPPORT_MASKS: dict[str, dict[str, str]] = {
    "CARD_NUMBER": {
        "pg": r"(\d{4})[\d \-]{6,11}(\d{4})",
        "mysql": r"([0-9]{4})[0-9 \-]{6,11}([0-9]{4})",
        "replacement_pg": r"\1-XXXX-XXXX-\2",
        "replacement_mysql": r"$1-XXXX-XXXX-$2",
    },
    "PAN": {
        "pg": r"\y([A-Z]{5})[0-9]{4}([A-Z])\y",
        "mysql": r"([A-Z]{5})[0-9]{4}([A-Z])",
        "replacement_pg": r"\1XXXX\2",
        "replacement_mysql": r"$1XXXX$2",
    },
    "AADHAAR": {
        "pg": r"\y\d{4}[ \-]\d{4}[ \-]\d{4}\y",
        "mysql": r"[0-9]{4}[ \-][0-9]{4}[ \-][0-9]{4}",
        "replacement_pg": "XXXX-XXXX-####",
        "replacement_mysql": "XXXX-XXXX-####",
    },
    "SSN": {
        "pg": r"\y\d{3}-\d{2}-\d{4}\y",
        "mysql": r"[0-9]{3}-[0-9]{2}-[0-9]{4}",
        "replacement_pg": "XXX-XX-####",
        "replacement_mysql": "XXX-XX-####",
    },
    # Phones: 10-digit mobiles starting 6-9, with +91 / 91 / 0091 prefixes
    # and optional space/dash separators.  The plus sign is escaped in both
    # dialects; the digit-boundary guards stop account/txn IDs matching.
    "PHONE": {
        "pg": r"(?<![\d])(?:\+91|0091|91(?=\d{10}(?!\d)))?[ \-]?[6-9]\d{4}[ \-]?\d{5}(?!\d)",
        "mysql": r"(?<![0-9])(?:\\+91|0091|91(?=[0-9]{10}(?![0-9])))?[ \\-]?[6-9][0-9]{4}[ \\-]?[0-9]{5}(?![0-9])",
        "replacement_pg": "+91-XXXXX-####",
        "replacement_mysql": "+91-XXXXX-####",
    },
    "EMAIL": {
        "pg": r"\y[A-Za-z0-9._%+\-]+(@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})",
        "mysql": r"[A-Za-z0-9._%+\\-]+(@[A-Za-z0-9.\\-]+\\.[A-Za-z]{2,})",
        "replacement_pg": r"****\1",
        "replacement_mysql": r"****$1",
    },
    # UPI IDs: local part masked, the @handle survives.
    "UPI_ID": {
        "pg": r"\y[A-Za-z0-9.\-+]+(@[a-zA-Z]{2,})",
        "mysql": r"[A-Za-z0-9.\\-+]+(@[a-zA-Z]{2,})",
        "replacement_pg": r"XXXX\1",
        "replacement_mysql": r"XXXX$1",
    },
    # Dates: keep the year, hide month/day (same rule as the DOB partial).
    "DOB": {
        "pg": r"\y((?:19|20)\d{2})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\y",
        "mysql": r"((?:19|20)[0-9]{2})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])",
        "replacement_pg": r"\1-XX-XX",
        "replacement_mysql": r"$1-XX-XX",
    },
    "IFSC": {
        "pg": r"\y[A-Z]{4}0[A-Z0-9]{6}\y",
        "mysql": r"[A-Z]{4}0[A-Z0-9]{6}",
        "replacement_pg": "SAFF0XXXXXX",
        "replacement_mysql": "SAFF0XXXXXX",
    },
}

# Types the SQL layer can mask in place.  PERSON_NAME is deliberately absent.
SQL_MASKABLE_TYPES = frozenset(_SUPPORT_MASKS.keys())


def build_pg_mask_expression(col_ref: str, pii_types: list[str]) -> str:
    """Build a nested regexp_replace(...) expression for PostgreSQL."""
    expr = col_ref
    for pii_type in pii_types:
        m = _SUPPORT_MASKS.get(pii_type)
        if m is None:
            continue
        pattern = m["pg"].replace("'", "''")
        replacement = m["replacement_pg"].replace("'", "''")
        expr = f"regexp_replace({expr}, '{pattern}', '{replacement}', 'g')"
    return expr


def build_mysql_mask_expression(col_ref: str, pii_types: list[str]) -> str:
    """Build a nested REGEXP_REPLACE(...) expression for MySQL."""
    expr = col_ref
    for pii_type in pii_types:
        m = _SUPPORT_MASKS.get(pii_type)
        if m is None:
            continue
        pattern = m["mysql"].replace("'", "\\'")
        replacement = m["replacement_mysql"].replace("'", "\\'")
        expr = f"REGEXP_REPLACE({expr}, '{pattern}', '{replacement}')"
    return expr


# ── Labelled corpus for the SQL-vs-Python cross-check ────────────────────────
# Each entry: (raw text, PII types the Phase 1 detectors find in it).
# A pattern is correct iff, after applying the generated SQL expression for
# exactly those types over the raw text, the Phase 1 detectors find nothing.
CORPUS: list[tuple[str, tuple[str, ...]]] = [
    ("4111 1111 1111 1111 was charged", ("CARD_NUMBER",)),
    ("card 4111-1111-1111-1111 blocked", ("CARD_NUMBER",)),
    ("raw 4111111111111111 digits", ("CARD_NUMBER",)),
    ("PAN ABCDE0000F on file", ("PAN",)),
    ("aadhaar 1234 5678 9012 linked", ("AADHAAR",)),
    ("aadhaar 1234-5678-9012 linked", ("AADHAAR",)),
    ("ssn 901-23-4567 provided", ("SSN",)),
    ("call 9000012345 today", ("PHONE",)),
    ("call +919000012345 today", ("PHONE",)),
    ("call +91 90000 12345 today", ("PHONE",)),
    ("call 919000012345 today", ("PHONE",)),
    ("call 0091 9000012345 today", ("PHONE",)),
    ("mail gill.sukhwinder7@webmail.example pls", ("EMAIL",)),
    ("upi krupa@saffronupi used", ("UPI_ID",)),
    ("dob 1982-09-25 verified", ("DOB",)),
    ("ifsc SAFF0001234 branch", ("IFSC",)),
    ("no personal information in this line at all", ()),
    ("balance range is 1-10L only", ()),
]

# Phase 1-equivalent Python detectors used to judge masked output.
_DETECTOR_PATTERNS: dict[str, re.Pattern] = {
    "CARD_NUMBER": re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
    "PAN":         re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    "AADHAAR":     re.compile(r"(?<!\d)\d{4}[ -]\d{4}[ -]\d{4}(?!\d)"),
    "SSN":         re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    "PHONE":       re.compile(
        r"(?<!\d)(?:(?:\+91|0091|91(?=\d{10}(?!\d)))[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)"
    ),
    "EMAIL":       re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "UPI_ID":      re.compile(r"\b[A-Za-z0-9.\-+]+@(?:saffronupi|oksbi|okaxis|paytm|ybl|upi)\b"),
    "DOB":         re.compile(r"\b(?:19|20)\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])\b"),
    "IFSC":        re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
}


def corpus_expected_types(text: str) -> tuple[str, ...]:
    """Return the corpus-declared types for *text* (exact-match lookup)."""
    for raw, types in CORPUS:
        if raw == text:
            return types
    raise KeyError(f"corpus has no entry for {text!r}")


def residual_types_in(text: str) -> list[str]:
    """Return PII types still detectable in (masked) *text*.

    UPI_ID and IFSC need more than shape: policy intentionally keeps the
    @handle and the SAFF0 prefix visible, and the masked placeholders are
    X-only.  So UPI counts only when the local part is not placeholder X's,
    and IFSC only when its six branch characters still contain a digit.
    """
    hits: list[str] = []
    for t, p in _DETECTOR_PATTERNS.items():
        if t == "UPI_ID":
            m = p.search(text)
            if m:
                local = text[: m.start()].split()[-1] if m.start() else ""
                # local part is whatever precedes '@' in the matched token
                token = text[m.start(): m.end()]
                local = token.split("@", 1)[0]
                if any(ch.isdigit() or ch.lower() != "x" for ch in local):
                    hits.append(t)
        elif t == "IFSC":
            for m in p.finditer(text):
                tail = m.group(0)[5:]  # six branch chars after SAFF0-style prefix
                if any(ch.isdigit() for ch in tail):
                    hits.append(t)
                    break
        elif p.search(text):
            hits.append(t)
    return hits


def _mask_text_with(dialect: str, text: str, types: tuple[str, ...]) -> str:
    """Apply the mask chain for *types* in pure Python, mirroring SQL semantics.

    Used by validate_patterns() for the Python side of the cross-check; the
    live-database tests execute the real generated SQL expressions instead.
    """
    out = text
    for t in types:
        m = _SUPPORT_MASKS[t]
        pat_src = m[dialect].replace("\\y", "\\b") if dialect == "pg" else m[dialect]
        if dialect == "mysql":
            # mysql entries are stored SQL-literal-escaped (\\d etc.);
            # undo that single layer before compiling in Python.
            pat_src = pat_src.replace("\\\\", "\\")
        pat = re.compile(pat_src)
        repl = (
            m["replacement_pg"] if dialect == "pg" else m["replacement_mysql"]
        )
        # MySQL $1 backreferences become Python \1; PG is already \1.
        if dialect == "mysql":
            repl = re.sub(r"\$(\d)", r"\\\1", repl)
        out = pat.sub(repl, out)
    return out


def validate_patterns(rules: dict[str, Any]) -> list[str]:
    """Cross-check every mask pattern against the labelled corpus.

    Returns a list of mismatches.  Callers must treat a non-empty result as a
    failure of the patterns (never of the corpus).
    """
    problems: list[str] = []
    for raw, types in CORPUS:
        for dialect in ("pg", "mysql"):
            masked = _mask_text_with(dialect, raw, types)
            left = [t for t in residual_types_in(masked) if t in types]
            if left:
                problems.append(
                    f"{dialect} mask leaves {left} visible: {raw!r} -> {masked!r}"
                )
        # Corpus labels must agree with the Python detectors on raw text.
        detected_raw = set(residual_types_in(raw)) & set(types)
        labelled = set(types)
        for t in labelled - detected_raw:
            problems.append(f"corpus labels {t} but Python detector does not fire: {raw!r}")
    return problems
