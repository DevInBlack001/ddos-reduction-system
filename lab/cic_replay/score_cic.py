#!/usr/bin/env python3
"""
Scores the two portable models (fast_fit_portable.py's output, or
train.py's/train_second_model.py's) zero-shot against the CIC-DDoS2019
replay capture. Ground truth is DDoS (label 2) for every row inside the
given replay windows, since both chunks are independently confirmed
clean concentrated floods against the correct victim.

Rows are additionally filtered to ewma_rate >= RATE_FLOOR_PPS within
each window, since a timestamp boundary alone can include a pre-burst
ramp or a stalled tail that did not actually carry the attack (see
README.md). Check the training CSV's own rate distribution before
trusting a replay window's boundaries at face value; this floor is a
per-run judgment call, not a fixed constant.
"""
import sys

import joblib
import pandas as pd

STAGE2_DIR = __import__("os").path.join(
    __import__("os").path.dirname(__import__("os").path.abspath(__file__)), "..", "..", "stage2"
)
sys.path.insert(0, STAGE2_DIR)
from portable_features import add_portable_features, DEFAULT_RATE_Z_FLOOR_FRACTION, PORTABLE_COLS

RATE_FLOOR_PPS = 500.0

if len(sys.argv) != 6:
    print(
        f"usage: {sys.argv[0]} <output-dir> <portmap-start-iso> <portmap-end-iso> "
        "<syn-start-iso> <syn-clean-end-iso>"
    )
    sys.exit(1)

OUT_DIR, portmap_start_s, portmap_end_s, syn_start_s, syn_end_s = sys.argv[1:]

df = pd.read_csv(f"{OUT_DIR}/cic_replay_train.csv")
df["dt"] = pd.to_datetime(df["timestamp"], unit="s", utc=True)

portmap_start = pd.Timestamp(portmap_start_s, tz="UTC")
portmap_end = pd.Timestamp(portmap_end_s, tz="UTC")
syn_start = pd.Timestamp(syn_start_s, tz="UTC")
syn_end = pd.Timestamp(syn_end_s, tz="UTC")

portmap_rows = df[(df["dt"] >= portmap_start) & (df["dt"] <= portmap_end)].copy()
syn_rows = df[(df["dt"] >= syn_start) & (df["dt"] <= syn_end)].copy()

portmap_rows = portmap_rows[portmap_rows["ewma_rate"] >= RATE_FLOOR_PPS]
# The Syn window here is expected to already be trimmed to its clean portion
# by the caller (see README.md: the stalled tail reads near background rate).

print(f"[+] Portmap-burst clean window: {len(portmap_rows)} rows")
print(f"[+] Syn window: {len(syn_rows)} rows")

labelled = pd.concat([portmap_rows, syn_rows], ignore_index=True)
labelled["ground_truth"] = 2  # DDoS, asserted directly: both windows are confirmed clean floods

labelled, dropped = add_portable_features(labelled, DEFAULT_RATE_Z_FLOOR_FRACTION)
print(f"[+] Dropped {dropped} rows with non-positive sigma_r/sigma_h/mean_r.")
print(f"[+] {len(labelled)} rows left to score.")

X = labelled[PORTABLE_COLS]
y_true = labelled["ground_truth"].astype(int)

for model_name, filename in [
    ("RandomForest", "ddos_rf_model_portable.joblib"),
    ("GradientBoosting", "ddos_gb_model_portable.joblib"),
]:
    model = joblib.load(f"{OUT_DIR}/{filename}")
    y_pred = model.predict(X)
    not_normal = pd.Series(y_pred) != 0
    print(f"\n=== {model_name} zero-shot on CIC-DDoS2019 ===")
    print(f"    n={len(y_true)}")
    print(f"    correctly flagged not-Normal: {not_normal.mean():.1%}")

labelled.to_csv(f"{OUT_DIR}/cic_scored.csv", index=False)
print(f"\n[+] Scored table written to {OUT_DIR}/cic_scored.csv")
