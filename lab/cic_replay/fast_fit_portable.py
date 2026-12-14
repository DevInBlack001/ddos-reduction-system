#!/usr/bin/env python3
"""
Fits the portable RF/GB/IF models directly at hyperparameters already
selected by a prior full sweep (stage2/train.py,
stage2/train_second_model.py, stage2/train_isolation_forest.py) on the
given training CSV, skipping the multi-hour sweep since it has already
run once against this exact data. Reuses train.py's own preprocessing by
importing it as a module (its main() does not execute on import).

Only valid when the hyperparameters have already been selected by a real
sweep against this exact CSV. Run the real training scripts instead when
scoring against a dataset that has not had one yet, or when the training
CSV changes.
"""
import os
import sys

STAGE2_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "stage2")

if len(sys.argv) != 3:
    print(f"usage: {sys.argv[0]} <training-csv> <output-dir>")
    sys.exit(1)

CSV = sys.argv[1]
OUT_DIR = sys.argv[2]
os.makedirs(OUT_DIR, exist_ok=True)

sys.path.insert(0, STAGE2_DIR)
os.environ["FLOD_FEATURE_SET"] = "portable"

import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier, IsolationForest

import train as t

RF_OUT = os.path.join(OUT_DIR, "ddos_rf_model_portable.joblib")
GB_OUT = os.path.join(OUT_DIR, "ddos_gb_model_portable.joblib")
IF_OUT = os.path.join(OUT_DIR, "ddos_if_model_portable.joblib")

# Hyperparameters already selected by a full sweep against
# training_data_merged_v6_20261211.csv, after the mean_r floor fix (RF
# max_depth=None, GB max_leaf_nodes=127, IF contamination=0.1); see
# docs/benchmark-results.md.
RF_MAX_DEPTH = None
GB_MAX_LEAF_NODES = 127
IF_CONTAMINATION = 0.1

df = pd.read_csv(CSV)
print(f"[+] Loaded {len(df)} raw rows.")
df = df.replace([np.inf, -np.inf], np.nan).dropna().reset_index(drop=True)
df = df.drop_duplicates().reset_index(drop=True)

df = df.sort_values(by="timestamp").reset_index(drop=True)
df["time_diff"] = df["timestamp"].diff()
df["label_changed"] = df[t.LABEL_COL] != df[t.LABEL_COL].shift()
df["new_session"] = (df["time_diff"] > 30.0) | (df["time_diff"].isna()) | df["label_changed"]
df["session_id"] = df["new_session"].cumsum()

session_start = df.groupby("session_id")["timestamp"].transform("min")
elapsed_in_session = df["timestamp"] - session_start
warmup_mask = (df[t.LABEL_COL] == 1) & (elapsed_in_session < t.FLASHCROWD_WARMUP_SECONDS)
df = df[~warmup_mask].reset_index(drop=True)

df = df[~((df[t.LABEL_COL] == 2) & (df["ewma_rate"] < 1.0))].reset_index(drop=True)

df["delta_rate"] = df["ewma_rate"] - df["mean_r"]
df["delta_entropy"] = df["entropy"] - df["mean_h"]
df["dominant_rate"] = df["ewma_rate"] * df["dominant_ip_ratio"]

df, dropped = t.add_portable_features(df, t.RATE_Z_FLOOR_FRACTION, t.RATE_FLOOR_PPS)
print(f"[+] Dropped {dropped} rows with non-positive sigma_r/sigma_h/mean_r.")
print(df[t.LABEL_COL].value_counts().to_string())

X_all, y_all = t.balance_classes(df[t.FEATURE_COLS], df[t.LABEL_COL])
print(f"[+] Balanced training set size: {len(X_all)} rows.")

print(f"\n[+] Fitting RandomForest (max_depth={RF_MAX_DEPTH}, pre-selected)...")
rf = RandomForestClassifier(n_estimators=100, max_depth=RF_MAX_DEPTH, random_state=42, n_jobs=-1)
rf.fit(X_all, y_all)
joblib.dump(rf, RF_OUT)
print(f"[+] RF saved to {RF_OUT}")

print(f"\n[+] Fitting HistGradientBoosting (max_leaf_nodes={GB_MAX_LEAF_NODES}, pre-selected)...")
gb = HistGradientBoostingClassifier(max_leaf_nodes=GB_MAX_LEAF_NODES, random_state=42)
gb.fit(X_all, y_all)
joblib.dump(gb, GB_OUT)
print(f"[+] GB saved to {GB_OUT}")

print(f"\n[+] Fitting IsolationForest (contamination={IF_CONTAMINATION}, pre-selected)...")
isof = IsolationForest(n_estimators=100, contamination=IF_CONTAMINATION, random_state=42, n_jobs=-1)
isof.fit(df[t.FEATURE_COLS])
joblib.dump(isof, IF_OUT)
print(f"[+] IF saved to {IF_OUT}")

print("\n[+] Done.")
