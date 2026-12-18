"""Shared detector result types."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class DetectorHit:
    """One detector's finding for a column.

    Attributes:
        detector:    Name of the detector that produced this hit
                     (e.g. ``"card_luhn"``, ``"column_hint"``).
        pii_type:    E.g. ``"CARD_NUMBER"``, ``"PHONE"``, ``"PAN"``.
        tag:         Proposed tag: ``PII_HIGH`` | ``FINANCIAL_CONFIDENTIAL`` |
                     ``REVIEW`` | ``NON_SENSITIVE``.
        match_count: Number of values that matched.
        total_count: Total non-null values examined.
        validated:   True when the detector uses a checksum or format constraint
                     (Luhn, PAN format, SSN format) so even 1 hit is reliable.
        content_kind: ``"value"`` for a plain column, ``"free_text"`` for a TEXT
                     column scanned with the free-text engine, ``"json"`` for
                     JSON/JSONB content.
        evidence:    Short human-readable note (no raw PII).
    """

    detector: str
    pii_type: str
    tag: str
    match_count: int
    total_count: int
    validated: bool = False
    content_kind: str = "value"
    evidence: str = ""

    @property
    def match_rate(self) -> float:
        if self.total_count == 0:
            return 0.0
        return self.match_count / self.total_count
