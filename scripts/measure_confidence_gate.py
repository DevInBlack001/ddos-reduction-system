#!/usr/bin/env python3
"""Share of captured windows that clear the auto-labeling confidence gate.

Reads a capture CSV (ddos_capture.csv or anomalous_capture.csv), scores every
row with the installed models on the feature set they were trained on, and
reports how many rows each model puts at or above the threshold, how many the
two models accept together, and the class they agree on.

Run on the host that holds the models, from the Stage 2 directory's Python:

    /opt/flod/stage2/venv/bin/python scripts/measure_confidence_gate.py \
        /var/lib/flod/ddos_capture.csv [--threshold 0.90] [--limit 50000]

Read only: no file is written.
"""

import argparse
import csv
import os
import sys

import joblib
import numpy as np

STAGE2 = os.environ.get("FLOD_STAGE2_DIR", "/opt/flod/stage2")
sys.path.insert(0, STAGE2)
os.environ.setdefault("FLOD_STATE_DIR", "/var/lib/flod")
import auto_label  # noqa: E402
import config  # noqa: E402

LABELS = {0: "Normal", 1: "Flash Crowd", 2: "DDoS"}


def load_rows(path, limit):
    with open(path, newline="") as f:
        reader = csv.reader(f)
        header = next(reader)
        rows = []
        for row in reader:
            if len(row) == len(header):
                rows.append(row)
    return header, rows[-limit:]


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("capture")
    p.add_argument("--threshold", type=float, default=config.AUTO_LABEL_CONFIDENCE_THRESHOLD)
    p.add_argument("--limit", type=int, default=50000, help="newest rows to score (default 50000)")
    args = p.parse_args()

    rf = joblib.load(config.MODEL_PATH)
    second = joblib.load(config.SECOND_MODEL_PATH)
    header, rows = load_rows(args.capture, args.limit)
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
    rf_p = rf.predict_proba(frame)
    sec_p = second.predict_proba(frame)
    n = len(frame)
    rf_top = rf.classes_[rf_p.argmax(axis=1)]
    sec_top = second.classes_[sec_p.argmax(axis=1)]
    rf_conf, sec_conf = rf_p.max(axis=1), sec_p.max(axis=1)
    agree = rf_top == sec_top
    accepted = agree & (rf_conf >= args.threshold) & (sec_conf >= args.threshold)

    print(f"capture={args.capture} rows_scored={n} skipped_no_portable_features={len(skipped)} "
          f"feature_set={config.FEATURE_SET} threshold={args.threshold}")
    print(f"RandomForest depth={getattr(rf, 'max_depth', None) or rf.estimators_[0].get_depth()}")
    for cls in sorted(set(rf_top)):
        mask = rf_top == cls
        print(f"  RF calls {LABELS.get(int(cls), cls)}: {mask.sum()} rows ({100 * mask.mean():.1f}%), "
              f"{100 * (rf_conf[mask] >= args.threshold).mean():.1f}% at or above threshold, "
              f"median confidence {np.median(rf_conf[mask]):.3f}")
    print(f"  second model at or above threshold: {100 * (sec_conf >= args.threshold).mean():.1f}%")
    print(f"  models agree on the class: {100 * agree.mean():.1f}%")
    print(f"  accepted by the gate (agree and both at or above threshold): {accepted.sum()} "
          f"({100 * accepted.mean():.1f}%)")
    for cls in sorted(set(rf_top[accepted])):
        print(f"    accepted as {LABELS.get(int(cls), cls)}: {(accepted & (rf_top == cls)).sum()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
