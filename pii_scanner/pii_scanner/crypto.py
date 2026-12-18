"""Shared cryptographic and HMAC-SHA256 token helpers.

Implements the exact normalisation and keyed HMAC-SHA256 derivation used by
PostgreSQL (_masking.hmac_token) and MySQL (saffron_masking.hmac_token):
  1. Lowercase the input value.
  2. Strip all whitespace and '-' separators.
  3. Compute RFC 2104 HMAC-SHA256 using the shared hex key and return lowercase hex.

Never exposes raw secrets or plaintext inputs in display helpers.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_NORM_RE = re.compile(r"[\s\-]+")


def normalize_hmac_input(value: str) -> str:
    """Normalize a sensitive identifier identically to PG/MySQL hmac_token."""
    return _NORM_RE.sub("", value.lower())


def compute_hmac_token(value: str, hmac_key_hex: str) -> str:
    """Compute a 64-character lowercase hex HMAC-SHA256 digest for *value*."""
    if not hmac_key_hex or not hmac_key_hex.strip():
        raise ValueError("MASKING_HMAC_KEY is required to compute HMAC tokens.")
    try:
        key_bytes = bytes.fromhex(hmac_key_hex.strip())
    except ValueError as exc:
        raise ValueError("MASKING_HMAC_KEY must be valid hexadecimal.") from exc
    norm = normalize_hmac_input(value)
    return hmac.new(key_bytes, norm.encode("utf-8"), hashlib.sha256).hexdigest()


def mask_hmac_display(digest: str, prefix_len: int = 4, suffix_len: int = 4) -> str:
    """Format an HMAC digest as a truncated safe display identifier."""
    clean = (digest or "").strip().lower()
    if len(clean) <= prefix_len + suffix_len:
        return f"HMAC: {clean}"
    return f"HMAC: {clean[:prefix_len]}...{clean[-suffix_len:]}"
