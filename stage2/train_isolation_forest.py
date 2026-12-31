#!/usr/bin/env python3
"""
train_isolation_forest.py: Stage 2, V7's second model.

Separate from train.py on purpose: train.py stays RandomForest-only. This
script fits an unsupervised sklearn.ensemble.IsolationForest on the SAME
cleaned feature set train.py uses, on the Normal and Flash Crowd rows only.
DDoS rows are never fitted; they are used to choose the contamination.

Why benign rows only: pooled with the other labels, DDoS is a common mode of
the fitted data and stops being an outlier (held-out DDoS recall 29.4% on the
portable set). Fitted on benign rows, anything unlike ordinary traffic is an
outlier, and held-out DDoS recall was 60.0% at contamination 0.05 (Leave One
Session Out, 24 Dec 2026, simulated lab environment).

Both models run in production every window, side by side, see
stage2/ipc_receiver.py.
"""

import os
import sys
import warnings
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from portable_features import (PORTABLE_COLS, add_portable_features, feature_set_from_env,
                               rate_z_floor_fraction_from_env, rate_floor_pps_from_env, required_raw_cols,
                               with_v16_columns)
import csv_trust
import hyperparam_cache
import model_registry

# See train.py's matching comment: n_jobs=-1 below triggers a cosmetic
# sklearn/joblib warning about config propagation that doesn't apply here,
# since nothing in this script touches sklearn's global config.
warnings.filterwarnings(
    "ignore",
    message=r".*should be used with `sklearn\.utils\.parallel\.Parallel`.*",
    category=UserWarning,
)
# See train.py's matching comment: the filter above misses joblib's
# spawned workers entirely, only PYTHONWARNINGS reaches those.
os.environ.setdefault("PYTHONWARNINGS", "ignore::UserWarning:sklearn.utils.parallel")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CSV_PATH = os.path.join(os.path.dirname(SCRIPT_DIR), "stage1", "training_data.csv")
# FLOD_FEATURE_SET=portable swaps raw rate and entropy for baseline-relative
# features (see portable_features.py).
try:
    FEATURE_SET = feature_set_from_env()
except ValueError as e:
    print(f"[-] Error: {e}")
    sys.exit(1)
RATE_Z_FLOOR_FRACTION = rate_z_floor_fraction_from_env()
RATE_FLOOR_PPS = rate_floor_pps_from_env()
# Portable gets its own default filename, see train.py's matching comment.
IF_MODEL_PATH = os.environ.get(
    "IF_MODEL_PATH",
    os.path.join(SCRIPT_DIR, "ddos_if_model_portable.joblib" if FEATURE_SET == "portable" else "ddos_if_model.joblib"),
)
# Seconds from the start of a Flash Crowd session still treated as the
# generator's own ramp-up. See train.py's own comment on the matching
# constant for why this is duration based, not rate based.
FLASHCROWD_WARMUP_SECONDS = float(os.environ.get("FLOD_FLASHCROWD_WARMUP_SECONDS", "15"))

# Matches train.py's FEATURE_COLS_LOCAL/FEATURE_COLS_PORTABLE exactly. Kept
# as separate literals rather than imported from train.py, since train.py
# is not a module meant to be imported (it runs as a script), and
# duplicating two lists is a smaller risk than coupling two independently
# run training scripts together.
FEATURE_COLS_LOCAL = [
    "entropy",
    "ewma_rate",
    "mean_h",
    "mean_r",
    "sigma_h",
    "sigma_r",
    "proto_ratio",
    "dominant_ip_ratio",
    "delta_rate",
    "delta_entropy",
    "dominant_rate",
    "source_port_entropy",
    "ttl_variance",
    "fingerprint_diversity"
]
FEATURE_COLS_PORTABLE = PORTABLE_COLS
FEATURE_COLS = FEATURE_COLS_PORTABLE if FEATURE_SET == "portable" else FEATURE_COLS_LOCAL
LABEL_COL = "label"

# contamination is swept the same way train.py sweeps max_depth: rather than
# fix what fraction of the training set IsolationForest treats as outliers,
# try a range and keep whichever value best separates DDoS rows from benign
# ones in the outlier-rate sanity check below. Unlike max_depth's LOSO
# accuracy, the raw separation (DDoS outlier rate minus benign outlier rate)
# does not peak partway through this range, it keeps climbing as contamination
# grows, because a bigger contamination just flags more of everything. Picking
# the candidate with the largest raw separation would walk to the edge of
# whatever range is given here rather than finding a real optimum, the same
# failure shape already fixed once in this project for the entropy floor,
# where an unconstrained criterion flagged a large share of ordinary traffic.
# So the benign outlier rate is capped, and the winner is whichever
# contamination gives the best DDoS separation without exceeding it. This
# keeps "Anomalous" a rare signal on ordinary traffic instead of background
# noise. Both the cap and the candidate range are starting points, not values
# proven optimal against live traffic.
BENIGN_OUTLIER_RATE_CAP = 0.05
FALLBACK_CONTAMINATION = 0.05
DEFAULT_CANDIDATE_CONTAMINATIONS = [0.01, 0.02, 0.03, 0.04, 0.05, 0.075, 0.1]


def resolve_candidate_contaminations(model_out=None):
    """Candidate contamination values for the sweep below. FLOD_CONTAMINATIONS
    overrides the full default sweep with a comma-separated list, or a
    single value to skip the sweep and fit directly at that value, which
    is the fast path for a routine retrain once a value has already been
    chosen once against this dataset. Prompts on a real terminal when the
    env var is not set, so an operator running this by hand can choose a
    short list without editing the script. An unattended run (the retrain
    timer, CI) with a cached contamination from a previous run against this
    model_out takes that fast path automatically instead of resweeping
    every cycle; set FLOD_FORCE_RESWEEP=1 to ignore the cache. Only an
    unattended run with no cache yet keeps the full default sweep."""
    default = DEFAULT_CANDIDATE_CONTAMINATIONS
    raw = os.environ.get("FLOD_CONTAMINATIONS")
    if raw is None and not sys.stdin.isatty() and model_out:
        cached = hyperparam_cache.read_cached(model_out, "contamination")
        if cached is not None:
            print(f"[+] Reusing cached contamination={cached} from a previous retrain "
                  f"({hyperparam_cache.cache_path_for(model_out)}); set FLOD_FORCE_RESWEEP=1 to sweep fresh.")
            return [cached]
    if raw is None and sys.stdin.isatty():
        shown = ",".join(str(c) for c in default)
        raw = input(f"[?] Candidate contamination values to sweep (comma-separated, "
                     f"default {shown}): ").strip() or None
    if not raw:
        return default
    return [float(tok.strip()) for tok in raw.split(",")]


HELD_OUT_FOLDS = 5


def held_out_folds(df):
    """(train index, held out index) pairs, split by session so a session is
    never in both. Falls back to no folds when there are too few sessions."""
    from sklearn.model_selection import GroupKFold
    groups = df["session_id"].to_numpy()
    splits = min(HELD_OUT_FOLDS, len(set(groups)))
    if splits < 2:
        return []
    return list(GroupKFold(n_splits=splits).split(df, groups=groups))


def held_out_rates(df, folds, contamination):
    """(DDoS outlier rate, benign outlier rate) on held out sessions, fitting each
    fold on the benign rows of its training sessions only."""
    ddos_hits = ddos_total = benign_hits = benign_total = 0
    for train_idx, test_idx in folds:
        train = df.iloc[train_idx]
        train = train[train[LABEL_COL] != 2]
        if train.empty:
            continue
        clf = IsolationForest(n_estimators=100, contamination=contamination,
                              random_state=42, n_jobs=-1).fit(train[FEATURE_COLS])
        test = df.iloc[test_idx]
        flagged = clf.predict(test[FEATURE_COLS]) == -1
        is_ddos = (test[LABEL_COL] == 2).to_numpy()
        ddos_hits += int(flagged[is_ddos].sum())
        ddos_total += int(is_ddos.sum())
        benign_hits += int(flagged[~is_ddos].sum())
        benign_total += int((~is_ddos).sum())
    return (ddos_hits / ddos_total if ddos_total else 0.0,
            benign_hits / benign_total if benign_total else 0.0)


def main():
    global FEATURE_COLS
    sys.stdout.reconfigure(line_buffering=True)
    print("=== FLOD System: Stage 2 Isolation Forest Training (V7) ===")
    print(f"[+] FLOD_FEATURE_SET={FEATURE_SET} ({len(FEATURE_COLS)} features: {', '.join(FEATURE_COLS)})")

    # Same arg handling as train.py: <csv_path> [<model_out_path>].
    if len(sys.argv) > 1:
        csv_file = sys.argv[1]
        if not os.path.exists(csv_file):
            print(f"[-] Error: '{csv_file}' not found.")
            sys.exit(1)
    else:
        csv_file = CSV_PATH
        if not os.path.exists(csv_file):
            csv_file = "training_data.csv"
            if not os.path.exists(csv_file):
                print(f"[-] Error: Training data not found at '{CSV_PATH}' or './training_data.csv'")
                print("    Please copy the collected CSV file to this directory and run again.")
                sys.exit(1)
    model_out = sys.argv[2] if len(sys.argv) > 2 else IF_MODEL_PATH

    problem = csv_trust.problem_with(csv_file)
    if problem:
        print(f"[-] Error: {problem}")
        sys.exit(1)

    print(f"[+] Loading dataset from: {csv_file}")
    df = pd.read_csv(csv_file)
    print(f"[+] Loaded {len(df)} raw rows.")
    csv_rows = int(len(df))


    try:

        FEATURE_COLS = with_v16_columns(FEATURE_COLS, df.columns)

    except ValueError as exc:

        print(f"[-] Error: '{csv_file}': {exc}")

        sys.exit(1)


    required = required_raw_cols(FEATURE_COLS) + [LABEL_COL, "timestamp"]
    missing_cols = [c for c in required if c not in df.columns]
    if missing_cols:
        print(f"[-] Error: '{csv_file}' is missing column(s): {', '.join(missing_cols)}")
        print("    This looks like a pre-V7 capture. Recapture with the current sensor")
        print("    before training, or point this script at a CSV that already has them.")
        sys.exit(1)

    # Same cleaning as train.py, so both models see the same shape of data.
    # An Isolation Forest fit against noise train.py would have dropped
    # would learn that noise as "familiar," undermining the whole point of
    # flagging unfamiliar traffic.
    df = df.replace([np.inf, -np.inf], np.nan).dropna().reset_index(drop=True)

    dup_count = df.duplicated().sum()
    if dup_count > 0:
        print(f"[!] Dropping {dup_count} exact-duplicate rows found in the dataset.")
        df = df.drop_duplicates().reset_index(drop=True)

    # Session detection, same heuristic as train.py, needed here only to
    # locate each Flash Crowd session's own start for the warm-up filter
    # below; this model pools every label together and never keys on
    # session_id for anything else.
    df = df.sort_values(by="timestamp").reset_index(drop=True)
    df["time_diff"] = df["timestamp"].diff()
    df["label_changed"] = df[LABEL_COL] != df[LABEL_COL].shift()
    df["new_session"] = (df["time_diff"] > 30.0) | (df["time_diff"].isna()) | df["label_changed"]
    df["session_id"] = df["new_session"].cumsum()

    session_start = df.groupby("session_id")["timestamp"].transform("min")
    elapsed_in_session = df["timestamp"] - session_start
    warmup_mask = (df[LABEL_COL] == 1) & (elapsed_in_session < FLASHCROWD_WARMUP_SECONDS)
    warmup_count = warmup_mask.sum()
    if warmup_count > 0:
        print(f"[!] Dropping {warmup_count} Flash Crowd rows within "
              f"{FLASHCROWD_WARMUP_SECONDS:.0f}s of their session's own start (generator ramp-up).")
    df = df[~warmup_mask].reset_index(drop=True)
    df = df.drop(columns=["time_diff", "label_changed", "new_session"])

    dropped_idle_ddos = ((df[LABEL_COL] == 2) & (df["ewma_rate"] < 1.0)).sum()
    if dropped_idle_ddos > 0:
        print(f"[!] Dropping {dropped_idle_ddos} idle rows mislabeled as DDoS (rate < 1 pps).")
    df = df[~((df[LABEL_COL] == 2) & (df["ewma_rate"] < 1.0))].reset_index(drop=True)

    df["delta_rate"] = df["ewma_rate"] - df["mean_r"]
    df["delta_entropy"] = df["entropy"] - df["mean_h"]
    df["dominant_rate"] = df["ewma_rate"] * df["dominant_ip_ratio"]

    df, dropped = add_portable_features(df, RATE_Z_FLOOR_FRACTION, RATE_FLOOR_PPS)
    if dropped:
        print(f"[!] Dropping {dropped} rows with a non-positive sigma_r, sigma_h or mean_r "
              "(the portable features divide by them).")

    benign_df = df[df[LABEL_COL] != 2].reset_index(drop=True)
    print(f"\n[+] Fitting on {len(benign_df)} Normal and Flash Crowd rows; "
          f"{int((df[LABEL_COL] == 2).sum())} DDoS rows are used only to choose the contamination.")
    if benign_df.empty:
        print("[-] Error: no Normal or Flash Crowd rows to fit on.")
        sys.exit(1)

    X = benign_df[FEATURE_COLS]

    # The label column is not an input. DDoS rows only pick the contamination,
    # scored on sessions held out of each fit.
    ddos_present = (df[LABEL_COL] == 2).any()
    cache_to_write = None
    if not ddos_present:
        print("\n[-] No DDoS-labeled rows present, contamination cannot be swept. "
              f"Falling back to an UNVALIDATED default contamination={FALLBACK_CONTAMINATION}.")
        best_contamination = FALLBACK_CONTAMINATION
        best_clf = None
        best_sep = None
    else:
        print("\n[+] Sweeping candidate contamination values against the "
              f"DDoS-vs-benign outlier rate gap (benign capped at {BENIGN_OUTLIER_RATE_CAP:.0%})...")
        best_contamination = None
        best_clf = None
        best_sep = None
        # Kept alongside the capped search so there is still something to
        # fall back to if every candidate happens to exceed the cap.
        least_noisy_contamination = None
        least_noisy_benign_rate = None
        CANDIDATE_CONTAMINATIONS = resolve_candidate_contaminations(model_out)
        folds = held_out_folds(df)
        for contamination in CANDIDATE_CONTAMINATIONS:
            ddos_rate, benign_rate = held_out_rates(df, folds, contamination)
            separation = ddos_rate - benign_rate
            within_cap = benign_rate <= BENIGN_OUTLIER_RATE_CAP
            print(f"[+] contamination={contamination}: held-out DDoS outlier rate={ddos_rate:.1%}, "
                  f"held-out benign outlier rate={benign_rate:.1%}, separation={separation:+.3f}"
                  f"{'' if within_cap else ' (over the benign cap, not eligible)'}")
            if within_cap and (best_sep is None or separation > best_sep):
                best_sep = separation
                best_contamination = contamination
            if least_noisy_benign_rate is None or benign_rate < least_noisy_benign_rate:
                least_noisy_benign_rate = benign_rate
                least_noisy_contamination = contamination

        if best_contamination is None:
            print(f"\n[!] No candidate kept the benign outlier rate at or below "
                  f"{BENIGN_OUTLIER_RATE_CAP:.0%}. Falling back to contamination="
                  f"{least_noisy_contamination}, the candidate with the lowest benign "
                  f"outlier rate ({least_noisy_benign_rate:.1%}).")
            best_contamination = least_noisy_contamination
        else:
            print(f"\n[+] Selected contamination={best_contamination} (separation={best_sep:+.3f}, "
                  f"benign outlier rate at or below the {BENIGN_OUTLIER_RATE_CAP:.0%} cap) for "
                  "the production model below. This was chosen fresh from the sessions currently "
                  "in the CSV, a different or expanded capture set may select a different value, "
                  "so re-run this script (not just reuse this number) whenever sessions change.")
        # The contamination swept this run is cached once the model is
        # promoted, so a rejected candidate leaves no value behind.
        cache_to_write = ("contamination", best_contamination)

    if best_clf is not None:
        if_clf = best_clf
    else:
        print(f"\n[+] Fitting IsolationForest (contamination={best_contamination})...")
        if_clf = IsolationForest(
            n_estimators=100,
            contamination=best_contamination,
            random_state=42,
            n_jobs=-1,
        )
        if_clf.fit(X)
        print("[+] Fit complete.")

    # Sanity diagnostic on the selected model: how it scores its own
    # training data, split by the label those rows actually carry (unused
    # during fitting). Not a validation metric, this only confirms the
    # model is not, say, flagging every DDoS row as an outlier (which would
    # just mean it re-learned the RandomForest's job) or flagging almost
    # nothing (too permissive to be useful).
    predictions = if_clf.predict(df[FEATURE_COLS])  # 1 = inlier, -1 = outlier
    df["_if_outlier"] = predictions == -1
    print("\n== Outlier Rate By Label (sanity check, not a validation metric) ==")
    for label in sorted(df[LABEL_COL].unique()):
        lbl_df = df[df[LABEL_COL] == label]
        outlier_rate = lbl_df["_if_outlier"].mean()
        print(f"  label {label}: {outlier_rate:.1%} of {len(lbl_df)} rows flagged as outliers")

    benign_mask = df[LABEL_COL] != 2
    ddos_mask = df[LABEL_COL] == 2
    benign_rate_final = float(df.loc[benign_mask, "_if_outlier"].mean()) if benign_mask.any() else None
    ddos_rate_final = float(df.loc[ddos_mask, "_if_outlier"].mean()) if ddos_mask.any() else None

    print(f"\n[+] Saving trained model to: {model_out}")
    promoted = model_registry.promote_if_passes(if_clf, model_out, {
        "script": "train_isolation_forest.py", "rows": int(len(benign_df)), "csv_rows": csv_rows,
        "contamination": float(best_contamination),
        "fit_on": "benign",
        "held_out_separation": None if best_sep is None else float(best_sep),
        "benign_outlier_rate": benign_rate_final,
        "ddos_outlier_rate": ddos_rate_final,
    })
    if promoted and cache_to_write:
        hyperparam_cache.write_cached(model_out, *cache_to_write)
    print("[+] Done!")


if __name__ == "__main__":
    main()
