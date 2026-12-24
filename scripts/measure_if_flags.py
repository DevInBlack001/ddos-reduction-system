#!/usr/bin/env python3
"""Share of captured windows the installed Isolation Forest flags as outliers.

Reads a capture CSV (ddos_capture.csv, anomalous_capture.csv, a training
capture), scores every row with the installed Isolation Forest on the feature
set it was trained on, and reports the flagged share. When the CSV carries a
label column with values, the share is also reported per label.

Run on the host that holds the models, from the Stage 2 directory's Python:

    /opt/flod/stage2/venv/bin/python scripts/measure_if_flags.py \
        /var/lib/flod/ddos_capture.csv [--limit 50000]

Read only: no file is written.
"""

import argparse
import csv
import os
import sys

import joblib

STAGE2 = os.environ.get("FLOD_STAGE2_DIR", "/opt/flod/stage2")
sys.path.insert(0, STAGE2)
os.environ.setdefault("FLOD_STATE_DIR", "/var/lib/flod")
import auto_label  # noqa: E402
import config  # noqa: E402

LABELS = {"0": "Normal", "1": "Flash Crowd", "2": "DDoS"}


def load_rows(path, limit):
    with open(path, newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        rows = [row for row in reader if len(row) == len(header)]
    return header, rows[-limit:]


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("capture")
    p.add_argument("--limit", type=int, default=50000, help="newest rows to score (default 50000)")
    args = p.parse_args()

    clf = joblib.load(config.IF_MODEL_PATH)
    header, rows = load_rows(args.capture, args.limit)
    label_idx = header.index("label") if "label" in header else None
    scorable = []
    for row in rows:
        try:
            features = auto_label._row_to_features(row, header)
        except (ValueError, KeyError, IndexError):
            continue
        if auto_label.is_row_degenerate(features):
            continue
        scorable.append((row, features))
    frame, covered, skipped = auto_label._model_frame(scorable)
    if frame.empty:
        print("no scorable rows")
        return 1
    flagged = clf.predict(frame) == -1
    print(f"capture={args.capture} rows_scored={len(frame)} skipped_no_portable_features={len(skipped)} "
          f"feature_set={config.FEATURE_SET}")
    print(f"Isolation Forest flags {flagged.sum()} rows ({100 * flagged.mean():.1f}%)")
    if label_idx is not None:
        labels = [covered[i][0][label_idx] for i in range(len(covered))]
        for value in sorted(set(labels)):
            if value == "":
                continue
            idx = [i for i, v in enumerate(labels) if v == value]
            share = 100 * flagged[idx].mean()
            print(f"  label {value} ({LABELS.get(value, value)}): {len(idx)} rows, {share:.1f}% flagged")
    return 0


if __name__ == "__main__":
    sys.exit(main())
