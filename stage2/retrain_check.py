#!/usr/bin/env python3
"""Exit 0 when a retrain is warranted, 1 when it can be skipped.

Used as the retrain service's ExecCondition. A retrain is warranted when the
training CSV holds at least FLOD_RETRAIN_MIN_NEW_ROWS rows beyond the count
recorded when the RandomForest was last trained, or when no record exists.
Any error exits 0, so a fault here never blocks retraining.

Usage: retrain_check.py <training.csv> <rf_model_path>
"""
import os
import sys

import csv_trust
import model_registry

DEFAULT_MIN_NEW_ROWS = 500


def count_rows(csv_path):
    with open(csv_path, "rb") as f:
        return max(sum(1 for _ in f) - 1, 0)


def should_retrain(csv_path, model_path, min_new_rows):
    meta = model_registry.read_meta(model_path)
    if not meta or "csv_rows" not in meta:
        return True, "no training record for the deployed model"
    new_rows = count_rows(csv_path) - int(meta["csv_rows"])
    if new_rows >= min_new_rows:
        return True, f"{new_rows} new rows (threshold {min_new_rows})"
    return False, f"{new_rows} new rows, below the threshold {min_new_rows}"


def main():
    if len(sys.argv) < 3:
        return 0
    problem = csv_trust.problem_with(sys.argv[1])
    if problem:
        print(f"retrain skipped: {problem}", file=sys.stderr)
        return 1
    try:
        min_rows = int(os.environ.get("FLOD_RETRAIN_MIN_NEW_ROWS", DEFAULT_MIN_NEW_ROWS))
        go, reason = should_retrain(sys.argv[1], sys.argv[2], min_rows)
    except Exception as e:
        print(f"retrain check failed ({e}); retraining anyway")
        return 0
    print(f"retrain {'needed' if go else 'skipped'}: {reason}")
    return 0 if go else 1


if __name__ == "__main__":
    sys.exit(main())
