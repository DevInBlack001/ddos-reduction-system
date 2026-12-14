#!/usr/bin/env python3
"""
Scores all three portable models (RandomForest, GradientBoosting,
IsolationForest) zero-shot against CIC-DDoS2019, both directions:
attack recall on the Portmap-burst and Syn flood windows (ground truth
DDoS, label 2), and false positive rate on the separately-replayed
CIC-DDoS2019 benign traffic (ground truth Normal, label 0).

Rows in the attack capture are filtered to ewma_rate >= RATE_FLOOR_PPS
within each window, since a timestamp boundary alone can include a
pre-burst ramp or a stalled tail that did not actually carry the attack
(see README.md). This floor is a per-run judgment call, not a fixed
constant; check the training CSV's own rate distribution before trusting
a replay window's boundaries at face value.

The Isolation Forest has no "Normal" or "DDoS" class, it only flags a
row as an outlier or not, so "correctly flagged" for it means "flagged
as an outlier" on attack data and "false positive" means the same flag
on benign data, exactly as benchmark-results.md's own Isolation Forest
sections already treat this.
"""
import os
import sys

import joblib
import pandas as pd

STAGE2_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "stage2")
sys.path.insert(0, STAGE2_DIR)
from portable_features import add_portable_features, DEFAULT_RATE_Z_FLOOR_FRACTION, DEFAULT_RATE_FLOOR_PPS, PORTABLE_COLS

RATE_FLOOR_PPS = 500.0

if len(sys.argv) != 7:
    print(
        f"usage: {sys.argv[0]} <model-dir> <attack-csv> <benign-csv> "
        "<portmap-start-iso> <portmap-end-iso> <syn-start-iso>"
    )
    print("    (syn end is taken as the last row of attack-csv: the sub-burst")
    print("     replay has no stalled tail the way the single-piece run did)")
    sys.exit(1)

MODEL_DIR, attack_csv, benign_csv, portmap_start_s, portmap_end_s, syn_start_s = sys.argv[1:]

MODELS = [
    ("RandomForest", "ddos_rf_model_portable.joblib"),
    ("GradientBoosting", "ddos_gb_model_portable.joblib"),
    ("IsolationForest", "ddos_if_model_portable.joblib"),
]


def prep(df):
    df = df.replace([float("inf"), float("-inf")], float("nan")).dropna().reset_index(drop=True)
    df, dropped = add_portable_features(df, DEFAULT_RATE_Z_FLOOR_FRACTION, DEFAULT_RATE_FLOOR_PPS)
    return df, dropped


# --- Attack side: ground truth DDoS ---
adf = pd.read_csv(attack_csv)
adf["dt"] = pd.to_datetime(adf["timestamp"], unit="s", utc=True)

portmap_start = pd.Timestamp(portmap_start_s, tz="UTC")
portmap_end = pd.Timestamp(portmap_end_s, tz="UTC")
syn_start = pd.Timestamp(syn_start_s, tz="UTC")

portmap_rows = adf[(adf["dt"] >= portmap_start) & (adf["dt"] <= portmap_end)].copy()
syn_rows = adf[adf["dt"] >= syn_start].copy()

portmap_rows = portmap_rows[portmap_rows["ewma_rate"] >= RATE_FLOOR_PPS]
syn_rows = syn_rows[syn_rows["ewma_rate"] >= RATE_FLOOR_PPS]

print(f"[+] Portmap-burst clean window: {len(portmap_rows)} rows")
print(f"[+] Syn window: {len(syn_rows)} rows")

attack = pd.concat([portmap_rows, syn_rows], ignore_index=True)
attack["ground_truth"] = 2
attack, dropped = prep(attack)
print(f"[+] Attack side: dropped {dropped} rows with non-positive sigma_r/sigma_h/mean_r, {len(attack)} left to score.")

# --- Benign side: ground truth Normal ---
bdf = pd.read_csv(benign_csv)
bdf["ground_truth"] = 0
benign, dropped = prep(bdf)
print(f"[+] Benign side: dropped {dropped} rows with non-positive sigma_r/sigma_h/mean_r, {len(benign)} left to score.")

X_attack = attack[PORTABLE_COLS]
X_benign = benign[PORTABLE_COLS]

print("\n=== Zero-shot CIC-DDoS2019 result, all three portable models ===")
for model_name, filename in MODELS:
    model = joblib.load(f"{MODEL_DIR}/{filename}")
    if model_name == "IsolationForest":
        attack_flagged = pd.Series(model.predict(X_attack)) == -1
        benign_flagged = pd.Series(model.predict(X_benign)) == -1
    else:
        attack_pred = model.predict(X_attack)
        benign_pred = model.predict(X_benign)
        attack_flagged = pd.Series(attack_pred) != 0
        benign_flagged = pd.Series(benign_pred) != 0

    recall = attack_flagged.mean()
    fpr = benign_flagged.mean()
    print(f"\n--- {model_name} ---")
    print(f"    attack recall (correctly flagged not-Normal/outlier): n={len(attack)}  {recall:.1%}")
    print(f"    false positive rate on CIC benign traffic: n={len(benign)}  {fpr:.1%}")

attack.to_csv(f"{MODEL_DIR}/cic_attack_scored.csv", index=False)
benign.to_csv(f"{MODEL_DIR}/cic_benign_scored.csv", index=False)
print(f"\n[+] Scored tables written to {MODEL_DIR}/cic_attack_scored.csv and cic_benign_scored.csv")
