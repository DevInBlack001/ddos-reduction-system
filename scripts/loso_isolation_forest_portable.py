#!/usr/bin/env python3
"""
loso_isolation_forest_portable.py: roadmap stage E. Holds the Isolation
Forest to the same Leave-One-Session-Out standard scripts/benchmark_fixed_threshold.py
already holds the RandomForest to, under FLOD_FEATURE_SET=portable.

Separate from benchmark_fixed_threshold.py because that script's FEATURE_COLS
is the local (non-portable) feature set, predates portable_features.py, and
already covers the RandomForest side; duplicating its whole RandomForest/fixed
threshold comparison here would answer a question stage E doesn't ask.
Preprocessing mirrors stage2/train.py's own portable-feature path exactly
(session detection, Flash Crowd warm-up drop, idle-DDoS drop,
add_portable_features), so eligible sessions and held-out rows here are the
same ones train.py's own portable RandomForest was evaluated against.
"""

import os
import sys
import time
import warnings

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, os.path.join(PROJECT_ROOT, "stage2"))
from portable_features import (PORTABLE_COLS, add_portable_features, rate_z_floor_fraction_from_env,
                               rate_floor_pps_from_env)

warnings.filterwarnings(
    "ignore",
    message=r".*should be used with `sklearn\.utils\.parallel\.Parallel`.*",
    category=UserWarning,
)
os.environ.setdefault("PYTHONWARNINGS", "ignore::UserWarning:sklearn.utils.parallel")

DEFAULT_CSV_PATH = os.path.join(PROJECT_ROOT, "lab", "training_data_merged_v6_20261211.csv")
LABEL_COL = "label"
LABEL_NAMES = {0: "Normal", 1: "Flash Crowd", 2: "DDoS"}
ATTACK_LABEL = 2
FLASHCROWD_WARMUP_SECONDS = float(os.environ.get("FLOD_FLASHCROWD_WARMUP_SECONDS", "15"))
BENIGN_OUTLIER_RATE_CAP = 0.05
CANDIDATE_CONTAMINATIONS = [0.01, 0.02, 0.05, 0.075, 0.1, 0.15, 0.2, 0.25]


def load_and_prepare(path, rate_z_floor_fraction, rate_floor_pps):
    if not os.path.exists(path):
        print(f"[-] Error: '{path}' not found.")
        sys.exit(1)
    df = pd.read_csv(path)
    df = df.replace([np.inf, -np.inf], np.nan).dropna().reset_index(drop=True)
    df = df.drop_duplicates().reset_index(drop=True)

    df = df.sort_values(by="timestamp").reset_index(drop=True)
    df["time_diff"] = df["timestamp"].diff()
    df["label_changed"] = df[LABEL_COL] != df[LABEL_COL].shift()
    df["new_session"] = (df["time_diff"] > 30.0) | (df["time_diff"].isna()) | df["label_changed"]
    df["session_id"] = df["new_session"].cumsum()

    session_start = df.groupby("session_id")["timestamp"].transform("min")
    elapsed_in_session = df["timestamp"] - session_start
    warmup_mask = (df[LABEL_COL] == 1) & (elapsed_in_session < FLASHCROWD_WARMUP_SECONDS)
    if warmup_mask.sum() > 0:
        print(f"[!] Dropping {warmup_mask.sum()} Flash Crowd rows within "
              f"{FLASHCROWD_WARMUP_SECONDS:.0f}s of their session's own start (generator ramp-up).")
    df = df[~warmup_mask].reset_index(drop=True)

    dropped_idle_ddos = ((df[LABEL_COL] == 2) & (df["ewma_rate"] < 1.0)).sum()
    if dropped_idle_ddos > 0:
        print(f"[!] Dropping {dropped_idle_ddos} idle rows mislabeled as DDoS (rate < 1 pps).")
    df = df[~((df[LABEL_COL] == 2) & (df["ewma_rate"] < 1.0))].reset_index(drop=True)

    df, dropped = add_portable_features(df, rate_z_floor_fraction, rate_floor_pps)
    if dropped:
        print(f"[!] Dropping {dropped} rows with a non-positive sigma_r, sigma_h or mean_r "
              "(the portable features divide by them).")
    return df


def eligible_sessions(df):
    sessions_per_label = df.groupby(LABEL_COL)["session_id"].nunique()
    return [
        sid for sid in sorted(df["session_id"].unique())
        if sessions_per_label.get(df.loc[df["session_id"] == sid, LABEL_COL].iloc[0], 0) >= 2
    ]


def if_pick_contamination(df):
    X = df[PORTABLE_COLS]
    is_ddos = (df[LABEL_COL] == 2).to_numpy()
    best_contamination, best_sep = None, None
    least_noisy_contamination, least_noisy_rate = None, None
    for contamination in CANDIDATE_CONTAMINATIONS:
        clf = IsolationForest(n_estimators=100, contamination=contamination, random_state=42, n_jobs=-1)
        clf.fit(X)
        outlier = clf.predict(X) == -1
        ddos_rate = outlier[is_ddos].mean()
        benign_rate = outlier[~is_ddos].mean()
        separation = ddos_rate - benign_rate
        within_cap = benign_rate <= BENIGN_OUTLIER_RATE_CAP
        print(f"[+] contamination={contamination}: DDoS outlier rate={ddos_rate:.1%}, "
              f"benign outlier rate={benign_rate:.1%}, separation={separation:+.3f}"
              f"{'' if within_cap else ' (over the benign cap, not eligible)'}")
        if within_cap and (best_sep is None or separation > best_sep):
            best_sep, best_contamination = separation, contamination
        if least_noisy_rate is None or benign_rate < least_noisy_rate:
            least_noisy_rate, least_noisy_contamination = benign_rate, contamination
    if best_contamination is None:
        print(f"[!] No candidate kept the benign outlier rate at or below "
              f"{BENIGN_OUTLIER_RATE_CAP:.0%}. Falling back to contamination="
              f"{least_noisy_contamination} (lowest benign outlier rate, {least_noisy_rate:.1%}).")
        return least_noisy_contamination, None
    print(f"[+] Selected contamination={best_contamination} (separation={best_sep:+.3f})")
    return best_contamination, best_sep


def if_loso(df, eligible, contamination):
    outlier = pd.Series(index=df.index, dtype="bool")
    t0 = time.perf_counter()
    for sess_id in eligible:
        test_mask = df["session_id"] == sess_id
        train_df = df[~test_mask]
        clf = IsolationForest(n_estimators=100, contamination=contamination, random_state=42, n_jobs=-1)
        clf.fit(train_df[PORTABLE_COLS])
        outlier.loc[test_mask] = clf.predict(df.loc[test_mask, PORTABLE_COLS]) == -1
    loso_seconds = time.perf_counter() - t0
    return outlier, loso_seconds


def confusion(flags, is_attack):
    tp = int((flags & is_attack).sum())
    fp = int((flags & ~is_attack).sum())
    fn = int((~flags & is_attack).sum())
    tn = int((~flags & ~is_attack).sum())
    precision = tp / (tp + fp) if (tp + fp) else float("nan")
    recall = tp / (tp + fn) if (tp + fn) else float("nan")
    f1 = (2 * precision * recall / (precision + recall)
          if (precision + recall) and precision == precision and recall == recall
          else float("nan"))
    fpr = fp / (fp + tn) if (fp + tn) else float("nan")
    fnr = fn / (fn + tp) if (fn + tp) else float("nan")
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall, "f1": f1,
            "fpr": fpr, "fnr": fnr}


def fmt_pct(x):
    return "n/a" if x != x else f"{100 * x:.1f}%"


def main():
    print("=== Stage E: Isolation Forest LOSO, portable feature set ===")
    csv_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_CSV_PATH
    rate_z_floor_fraction = rate_z_floor_fraction_from_env()
    rate_floor_pps = rate_floor_pps_from_env()
    print(f"[+] Loading dataset from: {csv_path}")
    df = load_and_prepare(csv_path, rate_z_floor_fraction, rate_floor_pps)
    print(f"[+] {len(df)} rows after cleaning and portable feature derivation.")

    eligible = eligible_sessions(df)
    if not eligible:
        print("[-] Error: no label has >=2 sessions, LOSO cannot run on this CSV.")
        sys.exit(1)
    print(f"[+] {len(eligible)} of {df['session_id'].nunique()} sessions are LOSO-eligible "
          "(their label has at least 2 independent sessions in this dataset).")

    print("\n--- Isolation Forest: picking contamination on the full dataset ---")
    contamination, sep = if_pick_contamination(df)

    print("\n--- Isolation Forest: Leave-One-Session-Out at the selected contamination ---")
    outlier, loso_seconds = if_loso(df, eligible, contamination)

    held_out = df["session_id"].isin(eligible)
    df = df[held_out].reset_index(drop=True)
    df["if_flag"] = outlier[held_out].reset_index(drop=True)

    print(f"\n=== Held-out outlier rate by scenario ({len(df)} rows across "
          f"{len(eligible)} held-out sessions, {loso_seconds:.1f}s) ===")
    print(f"Selected contamination={contamination}"
          + (f", full-dataset separation={sep:+.3f}" if sep is not None else ""))
    for label in (0, 1, 2):
        sub = df[df[LABEL_COL] == label]
        if len(sub) == 0:
            continue
        print(f"  {LABEL_NAMES[label]:<12} {sub['if_flag'].mean():.1%} of {len(sub)} rows flagged as outliers")
    print("This is not a DDoS/not-DDoS decision; the Isolation Forest is never")
    print("trained to make one. It flags traffic unlike anything in training,")
    print("attack or benign. The confusion matrix below treats an outlier flag")
    print("as a DDoS vote purely to put a number against it, which is a")
    print("narrower question than what it is actually for.")

    is_attack = df[LABEL_COL] == ATTACK_LABEL
    c = confusion(df["if_flag"], is_attack)
    print(f"\nprecision={fmt_pct(c['precision'])}  recall={fmt_pct(c['recall'])}  "
          f"f1={fmt_pct(c['f1'])}  fpr={fmt_pct(c['fpr'])}  fnr={fmt_pct(c['fnr'])}")
    print(f"tp={c['tp']} fp={c['fp']} fn={c['fn']} tn={c['tn']}")

    fc = df[df[LABEL_COL] == 1]
    if len(fc):
        print(f"\nFlash Crowd traffic correctly left alone: {fmt_pct(1 - fc['if_flag'].mean())}")


if __name__ == "__main__":
    main()
