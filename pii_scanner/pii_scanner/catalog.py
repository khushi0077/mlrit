"""Catalog writer.

Builds ``catalog.yaml`` from scan results.  Raw PII values are NEVER
written here; only counts, rates, detector names, and tags appear.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from .detectors.base import DetectorHit

logger = logging.getLogger(__name__)


@dataclass
class ColumnResult:
    """Full scan result for one table.column."""

    database: str
    table: str
    column: str
    data_type: str
    tag: str
    pii_types: list[str]
    content_kind: str          # value | free_text | json
    confidence: float
    evidence: list[dict[str, Any]]  # one entry per DetectorHit (no raw PII)


def build_evidence(hits: list[DetectorHit]) -> list[dict[str, Any]]:
    """Convert DetectorHit list to safe evidence dicts (no raw values)."""
    out = []
    for h in hits:
        out.append(
            {
                "detector": h.detector,
                "pii_type": h.pii_type,
                "proposed_tag": h.tag,
                "match_count": h.match_count,
                "total_count": h.total_count,
                "match_rate": round(h.match_rate, 4),
                "validated": h.validated,
                "content_kind": h.content_kind,
                "note": h.evidence,  # already a safe string
            }
        )
    return out


def write_catalog(
    results: list[ColumnResult],
    out_path: Path,
) -> None:
    """Write *results* to *out_path* as YAML.

    The file is sorted by database → table → column for deterministic output.
    """
    rows = sorted(results, key=lambda r: (r.database, r.table, r.column))
    data = []
    for r in rows:
        data.append(
            {
                "database": r.database,
                "table": r.table,
                "column": r.column,
                "data_type": r.data_type,
                "tag": r.tag,
                "pii_types": r.pii_types,
                "content_kind": r.content_kind,
                "confidence": r.confidence,
                "evidence": r.evidence,
            }
        )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        yaml.dump(
            data,
            fh,
            default_flow_style=False,
            allow_unicode=True,
            sort_keys=False,
        )
    logger.info("Catalog written to %s (%d columns)", out_path, len(data))
    print(f"  Catalog written → {out_path}  ({len(data)} columns)")
