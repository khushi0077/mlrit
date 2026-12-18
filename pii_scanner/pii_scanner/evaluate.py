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


def _load_yaml(path: Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return [r for r in (data or []) if r.get("tag") is not None]


def run_evaluate(
    catalog_path: Path,
    ground_truth_path: Path,
) -> None:
    catalog = _load_yaml(catalog_path)
    truth_raw = yaml.safe_load(ground_truth_path.read_text(encoding="utf-8")) or []

    # Check how many entries are labelled
    labelled = [r for r in truth_raw if r.get("tag") is not None]
    total_gt = len(truth_raw)
    if not labelled:
        print(
            f"ground_truth.yaml has {total_gt} entries but none are labelled.\n"
            "Fill in 'tag' for each row by hand, then rerun evaluate.",
            file=sys.stderr,
        )
        sys.exit(1)

    if len(labelled) < total_gt:
        print(
            f"Warning: {total_gt - len(labelled)} of {total_gt} entries still have tag=null — "
            f"metrics cover only {len(labelled)} columns.",
            file=sys.stderr,
        )

    cat_index: dict[tuple[str, str], str] = {
        (r["table"], r["column"]): r["tag"] for r in catalog
    }
    truth_index: dict[tuple[str, str], str] = {
        (r["table"], r["column"]): r["tag"] for r in labelled
    }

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
    print()
