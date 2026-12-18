"""Evaluate command – compare catalog.yaml against ground_truth.yaml.

Metrics
-------
Recall (sensitivity):
    Of all columns the ground truth marks as sensitive (PII_HIGH,
    FINANCIAL_CONFIDENTIAL, or REVIEW), what fraction did the scanner
    also mark as sensitive (not NON_SENSITIVE)?
    A scanner that returns REVIEW for every column achieves recall=1.
    That is intentional: fail-closed means no sensitive column goes unmasked.

Precision:
    Of all columns the scanner marked sensitive, what fraction are genuinely
    sensitive according to ground truth?

Exact-tag accuracy:
    Fraction of columns where scanner tag == ground truth tag.

REVIEW is treated as protected:
    Both scanner and ground truth treat REVIEW as "mask this" — it counts
    as sensitive for recall/precision, and a scanner REVIEW on a ground-truth
    PII_HIGH column is a correct classification (protected, possibly labelled
    more precisely later).

Misses:
    False negatives: scanner said NON_SENSITIVE, ground truth said sensitive.
    These are the most dangerous errors.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import yaml

_SENSITIVE_TAGS = {"PII_HIGH", "FINANCIAL_CONFIDENTIAL", "REVIEW"}
_VALID_TAGS = _SENSITIVE_TAGS | {"NON_SENSITIVE"}
_VALID_PII_TYPES = frozenset({
    "CUSTOMER_ID", "ACCOUNT_NUMBER", "CARD_NUMBER", "PERSON_NAME", "PHONE",
    "EMAIL", "ADDRESS", "PAN", "AADHAAR", "SSN", "DOB", "IFSC", "UPI_ID",
    "BALANCE", "AMOUNT", "CREDIT_LIMIT", "INCOME", "OUTSTANDING",
    "SANCTIONED_AMOUNT", "CREDIT_SCORE", "TRANSACTION_ID", "CARD_EXPIRY",
    "DEMOGRAPHIC", "REFERENCE_NUMBER", "NONE",
})


def _load_yaml(path: Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if data is None:
        return []
    if not isinstance(data, list):
        raise ValueError(f"Expected YAML list in {path}, got {type(data).__name__}")
    return data


def _validate_and_index(
    rows: list[dict[str, Any]],
    source_name: str,
    *,
    allow_null_tag: bool,
) -> dict[tuple[str, str], str]:
    idx: dict[tuple[str, str], str] = {}
    for i, r in enumerate(rows):
        if not isinstance(r, dict) or not r.get("table") or not r.get("column"):
            raise ValueError(f"Invalid entry at index {i} in {source_name}: missing table/column")
        key = (str(r["table"]), str(r["column"]))
        if key in idx:
            raise ValueError(f"Duplicate (table, column) entry in {source_name}: {key[0]}.{key[1]}")
        tag = r.get("tag")
        if tag is None:
            if not allow_null_tag:
                raise ValueError(f"Missing tag in {source_name} for {key[0]}.{key[1]}")
            continue
        if tag not in _VALID_TAGS:
            raise ValueError(f"Invalid tag {tag!r} in {source_name} for {key[0]}.{key[1]}")
        pii_types = r.get("pii_types")
        if pii_types is not None:
            if not isinstance(pii_types, list):
                raise ValueError(f"Invalid pii_types in {source_name} for {key[0]}.{key[1]}")
            unknown = [t for t in pii_types if t not in _VALID_PII_TYPES]
            if unknown:
                raise ValueError(
                    f"Invalid pii_type(s) {unknown} in {source_name} for {key[0]}.{key[1]}"
                )
        idx[key] = tag
    return idx


def run_evaluate(
    catalog_path: Path,
    ground_truth_path: Path,
) -> None:
    catalog_raw = _load_yaml(catalog_path)
    truth_raw = _load_yaml(ground_truth_path)

    # Check how many entries are labelled before strict validation
    labelled = [r for r in truth_raw if isinstance(r, dict) and r.get("tag") is not None]
    total_gt = len(truth_raw)
    if not labelled:
        print(
            f"ground_truth.yaml has {total_gt} entries but none are labelled.\n"
            "Fill in 'tag' for each row by hand, then rerun evaluate.",
            file=sys.stderr,
        )
        sys.exit(1)

    cat_index = _validate_and_index(catalog_raw, str(catalog_path), allow_null_tag=False)
    truth_index = _validate_and_index(truth_raw, str(ground_truth_path), allow_null_tag=True)

    if len(truth_index) < total_gt:
        print(
            f"Warning: {total_gt - len(truth_index)} of {total_gt} entries still have tag=null — "
            f"metrics cover only {len(truth_index)} columns.",
            file=sys.stderr,
        )

    extra_in_catalog = sorted(set(cat_index) - set(truth_index))

    tp = fp = fn = exact = 0
    misses: list[dict[str, Any]] = []

    for key, true_tag in truth_index.items():
        pred_tag = cat_index.get(key)
        is_sens_truth = true_tag in _SENSITIVE_TAGS
        is_sens_pred = pred_tag in _SENSITIVE_TAGS if pred_tag else False

        if is_sens_truth and is_sens_pred:
            tp += 1
        elif is_sens_truth and not is_sens_pred:
            fn += 1
            misses.append({
                "table": key[0], "column": key[1],
                "truth": true_tag, "predicted": pred_tag or "NOT_IN_CATALOG",
                "miss_type": "FN (sensitive missed)",
            })
        elif not is_sens_truth and is_sens_pred:
            fp += 1
            misses.append({
                "table": key[0], "column": key[1],
                "truth": true_tag, "predicted": pred_tag,
                "miss_type": "FP (over-flagged)",
            })

        if pred_tag == true_tag:
            exact += 1

    total_sens_truth = tp + fn
    total_sens_pred  = tp + fp
    n = len(truth_index)

    recall    = tp / total_sens_truth if total_sens_truth else 0.0
    precision = tp / total_sens_pred  if total_sens_pred  else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    tag_acc = exact / n if n else 0.0

    print(f"\n{'─'*62}")
    print(f"  Evaluation report  ({len(labelled)} labelled / {total_gt} total columns)")
    print(f"{'─'*62}")
    print(f"  True positives  (sensitive, correctly flagged) : {tp}")
    print(f"  False negatives (sensitive, missed → NOT masked): {fn}  ← most dangerous")
    print(f"  False positives (safe, over-flagged)            : {fp}")
    print(f"  Recall     (sensitive columns not missed)       : {recall:.3f}")
    print(f"  Precision  (flagged columns that are sensitive) : {precision:.3f}")
    print(f"  F1                                              : {f1:.3f}")
    print(f"  Exact-tag accuracy                              : {tag_acc:.3f}")
    print(f"  Extra unlabelled catalog entries                : {len(extra_in_catalog)}")
    print(f"  Note: REVIEW counts as protected in all metrics.")
    print(f"{'─'*62}")

    if misses:
        print(f"\n  Misses ({len(misses)}):")
        for m in sorted(misses, key=lambda x: x["miss_type"]):
            print(
                f"    [{m['miss_type']}]  {m['table']}.{m['column']}"
                f"  truth={m['truth']}  predicted={m['predicted']}"
            )
    else:
        print("\n  No misses — scanner agrees with ground truth on all labelled columns.")
    if extra_in_catalog:
        print(f"\n  Unlabelled catalog entries ({len(extra_in_catalog)}):")
        for tbl, col in extra_in_catalog[:25]:
            print(f"    [EXTRA_IN_CATALOG]  {tbl}.{col}  predicted={cat_index[(tbl, col)]}")
    print()
