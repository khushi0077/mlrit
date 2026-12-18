"""Scanner orchestrator.

Wires together:
  adapter → name-set loader → detectors → tagger → overrides → catalog writer
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .adapters.base import AbstractAdapter, ColumnInfo
from .catalog import ColumnResult, build_evidence, write_catalog
from .detectors.base import DetectorHit
from .detectors.column_hint import detect_column_hint, is_safe_column
from .detectors.freetext import FreeTextScanner, _extract_json_strings
from .detectors.regex_detector import RegexDetector
from .tagger import assign_tag

logger = logging.getLogger(__name__)

# Columns whose values are loaded into the in-memory name set.
_NAME_SOURCE_COLUMNS: list[tuple[str, str]] = [
    ("customers", "cust_nm"),
    ("customers", "pita_nm"),
    ("cards", "NAME_ON_CARD"),
    ("accounts", "nominee_nm"),
]

# SQL types treated as free text: only true large-object TEXT columns.
# VARCHAR columns — even 80-char ones like narration-adjacent reference
# columns — are structured values; classifying them as free text made the
# policy apply REDACT_ALL where per-type rules (join IDs, account numbers)
# should have applied.
_FREETEXT_TYPES = frozenset({
    "text",
    "mediumtext",
    "longtext",
})

# SQL types treated as JSON.
_JSON_TYPES = frozenset({"jsonb", "json"})

# Short-code VARCHAR columns that must NOT be treated as free text.
_SHORT_CODE_COLUMNS = frozenset({
    "branch_code", "ifsc", "region", "segment", "category", "priority",
    "decision", "status", "channel", "mode", "gender", "occupation", "lang",
    "type", "flag", "acct_type", "card_network", "card_variant", "card_type",
    "card_status", "acct_status", "kyc_status", "kyc_mode", "ovd_type",
    "residency_status", "tax_form", "tin_country", "emp_type", "loan_type",
    "txn_status", "dr_cr", "assigned_to", "verified_by", "cust_nm",
    "pita_nm", "nominee_nm", "employer_nm", "counterparty",
})


def _is_freetext(col: ColumnInfo) -> bool:
    dt = col.data_type.lower()
    if dt in _JSON_TYPES:
        return False
    return dt in _FREETEXT_TYPES and col.column.lower() not in _SHORT_CODE_COLUMNS


def _is_json(col: ColumnInfo) -> bool:
    return col.data_type.lower() in _JSON_TYPES


def _load_name_set(adapter: AbstractAdapter, batch_size: int) -> frozenset[str]:
    """Load all distinct person names into a lower-cased frozenset.

    Values are held only in memory and never written to disk.
    """
    logger.info("Loading name set from known name columns …")
    names: set[str] = set()
    available_tables = set(adapter.list_tables())

    for table, column in _NAME_SOURCE_COLUMNS:
        if table not in available_tables:
            continue
        cols = {c.column.lower() for c in adapter.list_columns(table)}
        if column.lower() not in cols:
            continue
        actual_col = next(
            c.column for c in adapter.list_columns(table)
            if c.column.lower() == column.lower()
        )
        for batch in adapter.stream_column_values(table, actual_col, batch_size=batch_size):
            for v in batch:
                if v and len(v.strip()) > 1:
                    names.add(v.strip().lower())

    logger.info("Name set loaded: %d names", len(names))
    return frozenset(names)


def _build_override_index(rules: dict[str, Any]) -> dict[tuple[str, str], dict]:
    """Index overrides by (table, column) for O(1) lookup."""
    idx: dict[tuple[str, str], dict] = {}
    for entry in rules.get("overrides", []):
        key = (entry["table"], entry["column"])
        idx[key] = entry
    return idx


def run_scan(
    adapter: AbstractAdapter,
    db_label: str,
    rules: dict[str, Any],
    batch_size: int,
    sample_size: int,
    out_path: Path,
) -> list[ColumnResult]:
    """Run the full PII scan and write catalog.yaml."""

    name_set = _load_name_set(adapter, batch_size)
    regex_det = RegexDetector(rules)
    ft_scanner = FreeTextScanner(rules, name_set)
    override_index = _build_override_index(rules)

    results: list[ColumnResult] = []
    tables = adapter.list_tables()
    logger.info("Scanning %d tables on %s …", len(tables), db_label)

    for table in tables:
        columns = adapter.list_columns(table)
        logger.info("  Table %-30s  %d columns", table, len(columns))

        for col in columns:
            column = col.column
            data_type = col.data_type

            # 1. Column-name hints
            hint_hits: list[DetectorHit] = detect_column_hint(table, column, rules)
            safe_hint = is_safe_column(column, rules)

            # 2. Value scanning
            value_hits: list[DetectorHit] = []
            json_flag = _is_json(col)
            freetext_flag = _is_freetext(col)

            if json_flag or freetext_flag:
                # Buffer all leaf strings for a two-pass scan (regex + name).
                leaf_strings: list[str] = []
                for batch in adapter.stream_column_values(
                    table, column, batch_size=batch_size, sample_size=sample_size
                ):
                    for v in batch:
                        if v is None:
                            continue
                        if json_flag:
                            leaf_strings.extend(_extract_json_strings(v))
                        else:
                            leaf_strings.append(v)

                content_kind = "json" if json_flag else "free_text"

                def _one_batch():
                    yield leaf_strings

                regex_hits = regex_det.scan_batches(
                    _one_batch(), content_kind, column_name=column
                )

                # Name pass
                name_match, name_total = ft_scanner.count_name_hits(leaf_strings)
                if name_match > 0:
                    regex_hits.append(
                        DetectorHit(
                            detector="name_in_text",
                            pii_type="PERSON_NAME",
                            tag="PII_HIGH",
                            match_count=name_match,
                            total_count=name_total,
                            validated=False,
                            content_kind=content_kind,
                            evidence=(
                                f"name_in_text: {name_match}/{name_total} "
                                "values contained a known person name"
                            ),
                        )
                    )
                value_hits = regex_hits

            else:
                content_kind = "value"
                value_hits = regex_det.scan_batches(
                    adapter.stream_column_values(
                        table, column,
                        batch_size=batch_size,
                        sample_size=sample_size,
                    ),
                    content_kind,
                    column_name=column,
                )

            # 3. Merge and assign tag
            all_hits = hint_hits + value_hits
            tag, pii_types, confidence = assign_tag(
                column=column,
                hits=all_hits,
                rules=rules,
                safe_hint_matched=safe_hint,
            )

            # 4. Apply human-decision overrides (from rules.yaml section 0)
            override_key = (table, column)
            if override_key in override_index:
                ov = override_index[override_key]
                old_tag = tag
                tag = ov["tag"]
                pii_types = ov.get("pii_types", pii_types)
                confidence = 1.0  # human decision is definitive
                logger.debug(
                    "    OVERRIDE %s.%s: %s → %s (reason: %s)",
                    table, column, old_tag, tag,
                    ov.get("reason", "")[:60],
                )
                # Append override evidence
                all_hits = all_hits + [
                    DetectorHit(
                        detector="override",
                        pii_type=", ".join(pii_types) if pii_types else "NONE",
                        tag=tag,
                        match_count=1,
                        total_count=1,
                        validated=True,
                        content_kind=content_kind,
                        evidence=f"human override: {ov.get('reason', '')[:120]}",
                    )
                ]

            results.append(
                ColumnResult(
                    database=db_label,
                    table=table,
                    column=column,
                    data_type=data_type,
                    tag=tag,
                    pii_types=pii_types,
                    content_kind=content_kind,
                    confidence=confidence,
                    evidence=build_evidence(all_hits),
                )
            )

            logger.debug(
                "    %-30s  %-25s  conf=%.2f  pii=%s",
                f"{table}.{column}", tag, confidence, pii_types,
            )

    write_catalog(results, out_path)
    return results
