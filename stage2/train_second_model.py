#!/usr/bin/env python3
"""
train_second_model.py: Stage 2, V8's independent second opinion.

Separate from train.py and train_isolation_forest.py on purpose, same
reasoning as train_isolation_forest.py's own docstring: each training
script stays a self-contained thing an operator runs, not a module meant
to be imported. This one fits a HistGradientBoostingClassifier on the
same cleaned feature set train.py uses, all three labels, supervised,
the same as the RandomForest.

Why a second model at all: auto_label.py (see docs/specs/2026-09-13-
confidence-gated-labeling-design.md) only auto-labels a captured row when
this model and the RandomForest agree. Re-scoring a row with the same RF
that already has a blind spot for it just reproduces that blind spot with
new-found confidence; a second, differently built model (boosting builds
its trees sequentially correcting errors, a structurally different
process from the RF's bagged, independently grown trees) gives a
second opinion instead.
"""

import os
import sys
import warnings
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.utils import resample
from permutation_check import session_holdout_permutation_check
from portable_features import (PORTABLE_COLS, add_portable_features, feature_set_from_env,
                               rate_z_floor_fraction_from_env, rate_floor_pps_from_env, required_raw_cols,
                               with_v16_columns)
import hyperparam_cache
import model_registry

# See train.py's matching comment: cosmetic sklearn/joblib warning about
# config propagation that does not apply here.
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
# Same SECOND_MODEL_PATH environment variable config.py honours, so
# training against a production install can target the root-owned model
# directory Stage 2's auto_label.py actually reads from. Portable gets its
# own default filename so the two are never silently overwritten.
SECOND_MODEL_PATH = os.environ.get(
    "SECOND_MODEL_PATH",
    os.path.join(SCRIPT_DIR, "ddos_gb_model_portable.joblib" if FEATURE_SET == "portable" else "ddos_gb_model.joblib"),
)
# Seconds from the start of a Flash Crowd session still treated as the
# generator's own ramp-up. See train.py's own comment on the matching
# constant for why this is duration based, not rate based.
FLASHCROWD_WARMUP_SECONDS = float(os.environ.get("FLOD_FLASHCROWD_WARMUP_SECONDS", "15"))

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


def balance_classes(X, y):
    """Upsample every class to the size of the largest class. Training-split
    only, never call this on evaluation data. Duplicated from train.py
    rather than imported, same reasoning as train_isolation_forest.py's
    own FEATURE_COLS duplication: these are independently run scripts, not
    modules meant to import each other."""
    train_df = X.copy()
    train_df[LABEL_COL] = y.values
    per_class = [train_df[train_df[LABEL_COL] == lbl] for lbl in (0, 1, 2)]
    per_class = [d for d in per_class if len(d) > 0]
    if len(per_class) < 2:
        return X, y
    max_size = max(len(d) for d in per_class)
    upsampled = [resample(d, replace=True, n_samples=max_size, random_state=42) for d in per_class]
    balanced = pd.concat(upsampled, ignore_index=True)
    return balanced[FEATURE_COLS], balanced[LABEL_COL]


# max_leaf_nodes is HistGradientBoostingClassifier's rough equivalent of
# max_depth: it bounds how much a single tree in the ensemble can carve up
# the training set. Swept the same way train.py sweeps max_depth, for the
# same reason: the right value depends on how many independent sessions
# THIS dataset has per class, not a value tuned once on a different
# capture set. sklearn's own default is 31.
DEFAULT_CANDIDATE_MAX_LEAF_NODES = [3, 7, 15, 31, 63, 127, None]


def resolve_candidate_max_leaf_nodes(model_out=None):
    """Candidate max_leaf_nodes values for the LOSO sweep below.
    FLOD_MAX_LEAF_NODES overrides the full default sweep with a
    comma-separated list, "None" allowed for unlimited leaves, or a
    single value to skip the sweep and fit directly at that value, which
    is the fast path for a routine retrain once a value has already been
    chosen once against this dataset. Prompts on a real terminal when the
    env var is not set, so an operator running this by hand can choose a
    short list without editing the script. An unattended run (the retrain
    timer, CI) with a cached value from a previous run against this
    model_out takes that fast path automatically instead of resweeping
    every cycle; set FLOD_FORCE_RESWEEP=1 to ignore the cache. Only an
    unattended run with no cache yet keeps the full default sweep."""
    default = DEFAULT_CANDIDATE_MAX_LEAF_NODES
    raw = os.environ.get("FLOD_MAX_LEAF_NODES")
    if raw is None and not sys.stdin.isatty() and model_out:
        cached = hyperparam_cache.read_cached(model_out, "max_leaf_nodes")
        if cached is not None:
            print(f"[+] Reusing cached max_leaf_nodes={cached} from a previous retrain "
                  f"({hyperparam_cache.cache_path_for(model_out)}); set FLOD_FORCE_RESWEEP=1 to sweep fresh.")
            return [cached]
    if raw is None and sys.stdin.isatty():
        shown = ",".join("None" if n is None else str(n) for n in default)
        raw = input(f"[?] Candidate max_leaf_nodes values to sweep (comma-separated, "
                     f"\"None\" for unlimited, default {shown}): ").strip() or None
    if not raw:
        return default
    return [None if tok.strip().lower() == "none" else int(tok.strip()) for tok in raw.split(",")]
# Same fix as train.py's ACCURACY_TOLERANCE, for the same reason: picking
# the strict-highest LOSO accuracy has no penalty for complexity, the same
# failure shape already fixed once in this project for the entropy floor
# and again for the Isolation Forest's contamination sweep. The simplest
# max_leaf_nodes within this tolerance of the best accuracy seen wins
# instead. A starting point, not a proven value.
ACCURACY_TOLERANCE = 0.005


def main():
    global FEATURE_COLS
    sys.stdout.reconfigure(line_buffering=True)
    print("=== FLOD System: Stage 2 Second Model Training (V8) ===")
    print(f"[+] FLOD_FEATURE_SET={FEATURE_SET} ({len(FEATURE_COLS)} features: {', '.join(FEATURE_COLS)})")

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
    model_out = sys.argv[2] if len(sys.argv) > 2 else SECOND_MODEL_PATH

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

    df = df.replace([np.inf, -np.inf], np.nan).dropna().reset_index(drop=True)

    dup_count = df.duplicated().sum()
    if dup_count > 0:
        print(f"[!] Dropping {dup_count} exact-duplicate rows found in the dataset.")
        df = df.drop_duplicates().reset_index(drop=True)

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

    print("\n== Raw Class Distribution ==")
    print(df[LABEL_COL].value_counts().to_string())

    print("\n[+] Running Leave-One-Session-Out (LOSO) evaluation across candidate max_leaf_nodes...")
    sessions_per_label = df.groupby(LABEL_COL)["session_id"].nunique()
    all_sessions = sorted(df["session_id"].unique())

    eligible_sessions = []
    for sess_id in all_sessions:
        label = df[df["session_id"] == sess_id][LABEL_COL].iloc[0]
        if sessions_per_label.get(label, 0) < 2:
            print(f"[!] Session {sess_id} (label {label}): SKIPPED, only session for this "
                  f"label, holding it out would leave zero training examples of it.")
        else:
            eligible_sessions.append(sess_id)

    best_max_leaf_nodes = 31  # undocumented-data fallback if LOSO can't run at all below
    best_acc = -1.0
    cache_to_write = None
    sampled_folds = None
    best_fold_true, best_fold_pred = [], []

    if not eligible_sessions:
        print("[-] No label currently has >=2 sessions, LOSO cannot run yet. "
              f"Falling back to an UNVALIDATED default max_leaf_nodes={best_max_leaf_nodes}.")
    else:
        # Each fold's fit is independent of every other fold at a given
        # max_leaf_nodes, so folds run concurrently instead of one after
        # another, same reasoning and same pattern as train.py's RF LOSO
        # sweep. This one ran sequentially for a long time before the fix:
        # confirmed on the v3 dataset (417 detected sessions) taking over
        # 20 hours for the full 7-candidate sweep, the unbounded
        # max_leaf_nodes=None candidate alone running for hours on its
        # own, one session at a time, on a single core.
        # HistGradientBoostingClassifier has no n_jobs of its own to split
        # the way RandomForestClassifier's inner fit does, so this just
        # runs FOLD_WORKERS folds at once rather than also sub-dividing
        # each fold's own threads.
        FOLD_WORKERS = min(8, (os.cpu_count() or 4))

        def _fit_one_fold(sess_id, max_leaf_nodes):
            test_df = df[df["session_id"] == sess_id]
            train_df = df[df["session_id"] != sess_id]

            X_fold_train, y_fold_train = balance_classes(train_df[FEATURE_COLS], train_df[LABEL_COL])
            X_fold_test, y_fold_test = test_df[FEATURE_COLS], test_df[LABEL_COL]

            fold_clf = HistGradientBoostingClassifier(max_leaf_nodes=max_leaf_nodes, random_state=42)
            fold_clf.fit(X_fold_train, y_fold_train)
            y_fold_pred = fold_clf.predict(X_fold_test)
            return y_fold_test.values, y_fold_pred

        CANDIDATE_MAX_LEAF_NODES = resolve_candidate_max_leaf_nodes(model_out)
        # One candidate means no sweep is running, so the score only feeds the
        # promotion gate and uses a random sample of held out sessions.
        scored_sessions = eligible_sessions
        if len(CANDIDATE_MAX_LEAF_NODES) == 1:
            scored_sessions = hyperparam_cache.sample_sessions(df, eligible_sessions, LABEL_COL)
            if len(scored_sessions) < len(eligible_sessions):
                sampled_folds = len(scored_sessions)
                print(f"[+] Scoring {len(scored_sessions)} of {len(eligible_sessions)} held out "
                      "sessions (FLOD_LOSO_FOLD_FRACTION=1 scores all).")

        candidates = []  # (max_leaf_nodes, overall_acc, fold_true, fold_pred)
        for max_leaf_nodes in CANDIDATE_MAX_LEAF_NODES:
            fold_results = joblib.Parallel(n_jobs=FOLD_WORKERS)(
                joblib.delayed(_fit_one_fold)(sess_id, max_leaf_nodes) for sess_id in scored_sessions
            )
            fold_true, fold_pred = [], []
            for y_true, y_pred in fold_results:
                fold_true.extend(y_true)
                fold_pred.extend(y_pred)

            overall_acc = float(np.mean(np.array(fold_true) == np.array(fold_pred)))
            print(f"[+] max_leaf_nodes={max_leaf_nodes}: LOSO accuracy={overall_acc:.3f}")
            candidates.append((max_leaf_nodes, overall_acc, fold_true, fold_pred))

        peak_acc = max(acc for _, acc, _, _ in candidates)
        within_tolerance = [c for c in candidates if c[1] >= peak_acc - ACCURACY_TOLERANCE]
        # None (unlimited leaf nodes) sorts as the most complex, not the simplest.
        best_max_leaf_nodes, best_acc, best_fold_true, best_fold_pred = min(
            within_tolerance, key=lambda c: c[0] if c[0] is not None else float("inf")
        )

        # The max_leaf_nodes swept this run is cached once the model is
        # promoted, so a rejected candidate leaves no value behind.
        cache_to_write = ("max_leaf_nodes", best_max_leaf_nodes)

        # A sampled score near a gate threshold cannot decide the gate, so
        # the remaining held out sessions are scored too.
        if sampled_folds and model_registry.needs_full_evaluation(model_out, best_acc):
            scored = set(scored_sessions)
            remaining = [s for s in eligible_sessions if s not in scored]
            print(f"[+] Sampled accuracy {best_acc:.3f} is near a gate threshold: "
                  f"scoring the other {len(remaining)} held out sessions too.")
            extra = joblib.Parallel(n_jobs=FOLD_WORKERS)(
                joblib.delayed(_fit_one_fold)(sess_id, best_max_leaf_nodes) for sess_id in remaining
            )
            for y_true, y_pred in extra:
                best_fold_true.extend(y_true)
                best_fold_pred.extend(y_pred)
            best_acc = float(np.mean(np.array(best_fold_true) == np.array(best_fold_pred)))
            peak_acc = best_acc  # a single candidate, so the full figure is also its peak
            sampled_folds = None
            print(f"[+] Full LOSO accuracy={best_acc:.3f} over {len(eligible_sessions)} sessions.")

        print(f"\n[+] Peak LOSO accuracy {peak_acc:.3f}. Selected max_leaf_nodes="
              f"{best_max_leaf_nodes} (LOSO accuracy={best_acc:.3f}), the simplest value "
              f"within {ACCURACY_TOLERANCE:.1%} of the peak, for the production model below.")
        print("\n== LOSO Aggregate Classification Report (selected max_leaf_nodes, all held-out folds combined) ==")
        print(classification_report(best_fold_true, best_fold_pred, target_names=["Normal (0)", "Flash Crowd (1)", "DDoS (2)"], zero_division=0))
        print("\n== LOSO Aggregate Confusion Matrix (selected max_leaf_nodes) ==")
        print(confusion_matrix(best_fold_true, best_fold_pred))

    print("\n[+] Training final production model on all available data...")
    X_all, y_all = balance_classes(df[FEATURE_COLS], df[LABEL_COL])
    print(f"[+] Balanced production training set size: {len(X_all)} rows.")

    if len(X_all) < 100:
        print("[-] Warning: Dataset is very small. Classification results may be unreliable.")

    clf = HistGradientBoostingClassifier(max_leaf_nodes=best_max_leaf_nodes, random_state=42)
    clf.fit(X_all, y_all)
    print("[+] Model training complete.")

    # HistGradientBoostingClassifier has no .feature_importances_ (unlike
    # RandomForestClassifier), so this script has no equivalent section to
    # train.py's Feature Importances print, not an oversight.

    # Session-held-out permutation check, before the model on disk is
    # overwritten: see permutation_check.py's own docstring for why this
    # needs a fresh fit rather than the production model above.
    session_holdout_permutation_check(
        df, FEATURE_COLS, LABEL_COL,
        lambda: HistGradientBoostingClassifier(max_leaf_nodes=best_max_leaf_nodes, random_state=42),
    )

    print(f"\n[+] Saving trained model to: {model_out}")
    promoted = model_registry.promote_if_passes(clf, model_out, {
        "script": "train_second_model.py", "rows": int(len(df)), "csv_rows": csv_rows,
        "loso_acc": float(best_acc) if best_acc >= 0 else None,
        "sampled_folds": sampled_folds,
        "max_leaf_nodes": None if best_max_leaf_nodes is None else int(best_max_leaf_nodes),
    })
    if promoted and cache_to_write:
        hyperparam_cache.write_cached(model_out, *cache_to_write)
    print("[+] Done!")


if __name__ == "__main__":
    main()
