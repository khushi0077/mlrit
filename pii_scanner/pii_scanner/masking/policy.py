"""Policy resolver.

Loads policy.yaml and resolves role + catalog_entry → (action, params).

Actions
-------
REVEAL        – return the column value unchanged
PARTIAL       – apply a named format function in the SQL generator
HASH          – replace with HMAC token (keyed, DB-internal)
REDACT        – replace with a fixed literal string
REDACT_ALL    – for free-text: replace entire field (safe fallback)
MASK_IN_PLACE – for free-text: regex-replace each detected PII type
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class MaskingAction:
    action: str          # REVEAL | PARTIAL | HASH | REDACT | REDACT_ALL | MASK_IN_PLACE
    format: str | None   # partial format name, e.g. "partial_card"
    redact_as: str       # SQL literal, e.g. "'[REDACTED]'"


_REVEAL  = MaskingAction("REVEAL",  None, "NULL")
_REVIEW_REDACT = MaskingAction("REDACT", None, "'[REVIEW]'")


class PolicyResolver:
    """Resolves masking action for a single catalog column + role."""

    def __init__(self, policy: dict[str, Any]) -> None:
        self._policy = policy
        # Build role-name → role-config index
        self._roles: dict[str, dict] = {
            r["name"]: r for r in policy.get("roles", [])
        }
        self._tag_defaults: dict[str, dict] = policy.get("tag_defaults", {})
        self._pii_rules: dict[str, dict] = policy.get("pii_type_rules", {})
        self._freetext: dict[str, str] = policy.get("freetext_policy", {})
        self._json_pol: dict[str, str] = policy.get("json_policy", {})

    def role_names(self) -> list[str]:
        return list(self._roles.keys())

    def role_config(self, role: str) -> dict:
        return self._roles[role]

    def resolve(
        self,
        role: str,
        tag: str,
        pii_types: list[str],
        content_kind: str,   # "value" | "free_text" | "json"
    ) -> MaskingAction:
        """Return the MaskingAction for a column given its role, tag and types.

        Resolution order (first match wins):
          1. content_kind overrides (free_text / json policy)
          2. Per-pii_type rule for the strictest PII type
          3. Tag default
          4. Role default_action
        """
        role_cfg = self._roles.get(role, {})
        default_redact = role_cfg.get("redact_as", "'[REDACTED]'")

        # Admin always reveals (unless a per-type override exists)
        if role == "Admin":
            return _REVEAL

        # REVIEW tag: always redact for non-Admin
        if tag == "REVIEW":
            return _REVIEW_REDACT

        # Identifier-type rules take precedence over content_kind overrides:
        # join keys like customer/account/transaction IDs get their per-type
        # action (REVEAL for Support, HASH for Analyst) even when the column
        # was classified as free text by the scanner.
        _IDENTIFIER_TYPES = {"CUSTOMER_ID", "ACCOUNT_NUMBER", "TRANSACTION_ID"}
        _STRICTNESS = {"REDACT": 0, "HASH": 1, "PARTIAL": 2, "REVEAL": 3}
        if pii_types and set(pii_types) <= _IDENTIFIER_TYPES:
            best: MaskingAction | None = None
            for pii_type in pii_types:
                type_rule = self._pii_rules.get(pii_type, {}).get(role)
                if type_rule is None:
                    continue
                candidate = MaskingAction(
                    type_rule.get("action", "REDACT"),
                    type_rule.get("format"),
                    type_rule.get("redact_as", default_redact),
                )
                if best is None or _STRICTNESS.get(candidate.action, 0) < _STRICTNESS.get(best.action, 0):
                    best = candidate
            if best is not None:
                return best

        # content_kind override
        if content_kind == "json":
            action_str = self._json_pol.get(role, "REDACT_ALL")
            return MaskingAction(action_str, None, "'[CONTENT REDACTED]'")

        if content_kind == "free_text":
            action_str = self._freetext.get(role, "REDACT_ALL")
            if action_str == "MASK_IN_PLACE":
                return MaskingAction("MASK_IN_PLACE", None, "'[CONTENT REDACTED]'")
            return MaskingAction("REDACT_ALL", None, "'[CONTENT REDACTED]'")

        # Structured column: pick the strictest pii_type rule
        # Strictness order for action: REDACT > HASH > PARTIAL > REVEAL
        _strictness = {"REDACT": 0, "HASH": 1, "PARTIAL": 2, "REVEAL": 3}

        best: MaskingAction | None = None
        for pii_type in pii_types:
            type_rule = self._pii_rules.get(pii_type, {}).get(role)
            if type_rule is None:
                continue
            action = type_rule.get("action", "REDACT")
            fmt = type_rule.get("format")
            redact_as = type_rule.get("redact_as", default_redact)
            candidate = MaskingAction(action, fmt, redact_as)
            if best is None or _strictness.get(action, 0) < _strictness.get(best.action, 0):
                best = candidate

        if best is not None:
            return best

        # Tag default
        tag_rule = self._tag_defaults.get(tag, {}).get(role)
        if tag_rule:
            if isinstance(tag_rule, dict):
                return MaskingAction(
                    tag_rule.get("action", "REDACT"),
                    tag_rule.get("format"),
                    tag_rule.get("redact_as", default_redact),
                )
            return MaskingAction(tag_rule, None, default_redact)

        # Role default
        default = role_cfg.get("default_action", "REDACT")
        return MaskingAction(default, None, default_redact)
