#!/usr/bin/env python3
"""
train.py: Stage 2: Machine Learning Model Trainer
This script loads the raw CSV data collected from Stage 1, applies strict
preprocessing/cleaning rules to remove timing-jitter baseline contamination,
trains a Random Forest classifier, and saves the trained model.
"""

import os
import sys
import warnings
import joblib
import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.utils import resample
from portable_features import (PORTABLE_COLS, add_portable_features, feature_set_from_env,
                               rate_z_floor_fraction_from_env, rate_floor_pps_from_env, required_raw_cols,
                               with_v16_columns)
from permutation_check import session_holdout_permutation_check
import csv_trust
import hyperparam_cache
import model_registry

# n_jobs=-1 below fans RandomForestClassifier's fit/predict out to joblib
# workers; this specific sklearn/joblib version pairing warns on every such
# call that the current thread's sklearn config isn't propagated to those
# workers. Nothing here reads sklearn.get_config() or calls set_config(),
# so there is no config for a worker to miss. Cosmetic, not suppressed
# globally so an unrelated warning still surfaces.
warnings.filterwarnings(
    "ignore",
    message=r".*should be used with `sklearn\.utils\.parallel\.Parallel`.*",
    category=UserWarning,
)
# The filter above only covers this process's own thread. joblib's loky
# backend runs each worker as a separate interpreter, which does not
# inherit an in-memory warnings.filterwarnings() call, only environment
# variables it reads fresh at its own startup, so the same warning leaks
# from every worker regardless of the filter above. PYTHONWARNINGS is
# read by each spawned worker independently; setdefault so an operator's
# own PYTHONWARNINGS setting still wins if one is already set.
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
# Same MODEL_PATH environment variable config.py honours, so training run
# against a production install can be pointed at the root-owned model
# directory Stage 2 actually loads from, rather than silently writing a
# new model into the checkout that nothing running in production reads.
# The portable feature set gets its own default filename so the two are
# never silently overwritten by each other.
MODEL_PATH = os.environ.get(
    "MODEL_PATH",
    os.path.join(SCRIPT_DIR, "ddos_rf_model_portable.joblib" if FEATURE_SET == "portable" else "ddos_rf_model.joblib"),
)
# Seconds from the start of a Flash Crowd session still treated as the
# generator's own ramp-up rather than the session proper. Locust spins up
# simulated users gradually rather than hitting target load instantly, so
# the first several seconds of a real Flash Crowd session measure a rate
# climbing toward its target, not the class's own steady-state behavior.
# A starting point, not a proven value; override if a generator's own
# ramp-up timing changes.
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
    only, never call this on evaluation data."""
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

# Same variable and default auto_label.py reads (config.py imports logging
# setup and path constants, which a training run has no use for).
AUTO_LABEL_CONFIDENCE_THRESHOLD = float(os.environ.get("AUTO_LABEL_CONFIDENCE_THRESHOLD", "0.90"))


def confident_share(y_true, probas, classes, threshold):
    """Fraction of held-out rows the model gets right with a top-class
    probability of at least threshold. Rows below it can never pass the
    auto-labeling gate however correct they are."""
    top = np.max(probas, axis=1)
    predicted = np.asarray(classes)[np.argmax(probas, axis=1)]
    return float(np.mean((predicted == np.asarray(y_true)) & (top >= threshold)))


def resolve_candidate_depths(model_out=None):
    """Candidate max_depth values for the LOSO sweep below. FLOD_MAX_DEPTHS
    overrides the full default sweep with a comma-separated list, "None"
    allowed for unlimited depth (e.g. "2,5,None"), or a single value to
    skip the sweep and fit directly at that depth, which is the fast path
    for a routine retrain once a depth has already been chosen once
    against this dataset. Prompts on a real terminal when the env var is
    not set, so an operator running this by hand can choose a short list
    without editing the script. An unattended run (the retrain timer, CI)
    with a cached depth from a previous run against this model_out takes
    that fast path automatically instead of resweeping every cycle; set
    FLOD_FORCE_RESWEEP=1 to ignore the cache. Only an unattended run with
    no cache yet keeps the full default sweep."""
    default = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, None]
    raw = os.environ.get("FLOD_MAX_DEPTHS")
    if raw is None and not sys.stdin.isatty() and model_out:
        cached = hyperparam_cache.read_cached(model_out, "max_depth")
        if cached is not None:
            print(f"[+] Reusing cached max_depth={cached} from a previous retrain "
                  f"({hyperparam_cache.cache_path_for(model_out)}); set FLOD_FORCE_RESWEEP=1 to sweep fresh.")
            return [cached]
    if raw is None and sys.stdin.isatty():
        shown = ",".join("None" if d is None else str(d) for d in default)
        raw = input(f"[?] Candidate max_depth values to sweep (comma-separated, "
                     f"\"None\" for unlimited, default {shown}): ").strip() or None
    if not raw:
        return default
    return [None if tok.strip().lower() == "none" else int(tok.strip()) for tok in raw.split(",")]


def pick_depth(candidates, accuracy_tolerance, share_tolerance):
    """candidates: (depth, accuracy, confident_share, ...) tuples. Among the
    depths within accuracy_tolerance of the best accuracy, keep those within
    share_tolerance of the best confident share, then take the simplest. A
    forest too shallow to reach the auto-labeling confidence threshold on
    rows it classifies correctly makes that gate close to arbitrary, and
    LOSO accuracy alone cannot see that. None (unlimited depth) sorts as
    the most complex."""
    peak_acc = max(c[1] for c in candidates)
    near_peak = [c for c in candidates if c[1] >= peak_acc - accuracy_tolerance]
    best_share = max(c[2] for c in near_peak)
    confident = [c for c in near_peak if c[2] >= best_share - share_tolerance]
    return min(confident, key=lambda c: c[0] if c[0] is not None else float("inf"))


def main():
    global FEATURE_COLS
    sys.stdout.reconfigure(line_buffering=True)
    print("=== DDoS Reduction Project: Stage 2 Training ===")
    print(f"[+] FLOD_FEATURE_SET={FEATURE_SET} ({len(FEATURE_COLS)} features: {', '.join(FEATURE_COLS)})")

    # 1. Load Dataset. Optional args: <csv_path> [<model_out_path>], so a
    # capture from a different environment can be trained and saved
    # separately without overwriting the canonical file or model.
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
    model_out = sys.argv[2] if len(sys.argv) > 2 else MODEL_PATH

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

    # Drop rows with NaN or infinite values
    df = df.replace([np.inf, -np.inf], np.nan).dropna().reset_index(drop=True)

    # Drop exact-duplicate rows. Capture appends have landed the same rows in
    # the CSV more than once before (e.g. re-running a capture into the same
    # file); duplicates silently double a session's weight in the balanced
    # training set and in LOSO folds, which distorts both without raising
    # any error.
    dup_count = df.duplicated().sum()
    if dup_count > 0:
        print(f"[!] Dropping {dup_count} exact-duplicate rows found in the dataset.")
        df = df.drop_duplicates().reset_index(drop=True)

    # 2. Session detection, on the RAW rows, before any label-based filter
    # below removes any of them. A filter that deletes rows from the middle
    # of one real capture run opens up a >30s gap between whatever survives
    # on either side, which would otherwise register as two sessions instead
    # of one, understating how few independent draws a class actually has
    # and leaking one run's baseline into what LOSO thinks is a held-out,
    # independent fold.
    print("\n[+] Analysing capture sessions and features...")
    df = df.sort_values(by="timestamp").reset_index(drop=True)
    df["time_diff"] = df["timestamp"].diff()
    df["label_changed"] = df[LABEL_COL] != df[LABEL_COL].shift()
    df["new_session"] = (df["time_diff"] > 30.0) | (df["time_diff"].isna()) | df["label_changed"]
    df["session_id"] = df["new_session"].cumsum()

    # Flag sessions too short to be the deliberate capture docs/training.md
    # asks for (~4 minutes of peacetime, similarly sustained for the other
    # phases), rather than silently drop them: a thin session might still be
    # fine, but it's worth a human looking at before it's trusted.
    for sess_id, sess_df in df.groupby("session_id"):
        duration = sess_df["timestamp"].max() - sess_df["timestamp"].min()
        if duration < 60.0:
            print(f"[!] Session {sess_id} (label {sess_df[LABEL_COL].iloc[0]}) is only "
                  f"{duration:.1f}s / {len(sess_df)} rows, short enough to be a restart that "
                  f"barely got going rather than a deliberate capture. Worth checking by hand.")

    # Filter out flash-crowd warm-up rows that blur the boundary with Normal
    # traffic. By elapsed time since the session started, not by rate: a
    # rate threshold conflates "this is the generator's own startup
    # transient" with "this session's target rate happens to be low," which
    # are different questions. A session deliberately paced slow throughout
    # (not just at the start) has no rate-based tell to filter on, and a
    # rate threshold would wrongly gut it entirely rather than trim its
    # first few seconds. Elapsed time answers only the intended question.
    session_start = df.groupby("session_id")["timestamp"].transform("min")
    elapsed_in_session = df["timestamp"] - session_start
    warmup_mask = (df[LABEL_COL] == 1) & (elapsed_in_session < FLASHCROWD_WARMUP_SECONDS)
    warmup_count = warmup_mask.sum()
    if warmup_count > 0:
        print(f"[!] Dropping {warmup_count} Flash Crowd rows within "
              f"{FLASHCROWD_WARMUP_SECONDS:.0f}s of their session's own start (generator ramp-up).")
    df = df[~warmup_mask].reset_index(drop=True)

    # Filter out DDoS rows with essentially no traffic (rate < 1 pps): the
    # tail end of a capture after the flood stopped but the label had not yet
    # been reset to 0. A low-rate concentrated DDoS still runs to
    # tens of pps at minimum, so this floor is well below any real archetype
    # and only removes empty windows.
    dropped_idle_ddos = ((df[LABEL_COL] == 2) & (df["ewma_rate"] < 1.0)).sum()
    if dropped_idle_ddos > 0:
        print(f"[!] Dropping {dropped_idle_ddos} idle rows mislabeled as DDoS (rate < 1 pps).")
    df = df[~((df[LABEL_COL] == 2) & (df["ewma_rate"] < 1.0))].reset_index(drop=True)

    # Calculate delta features
    df["delta_rate"] = df["ewma_rate"] - df["mean_r"]
    df["delta_entropy"] = df["entropy"] - df["mean_h"]

    # dominant_rate: estimated pps of the single busiest source in the window
    # (ewma_rate * dominant_ip_ratio). Already used ad hoc in stage2.py's
    # enforcement guards; promoted here to an actual classifier input so the
    # RF sees it too, not just the post-classification block/ratelimit rule.
    df["dominant_rate"] = df["ewma_rate"] * df["dominant_ip_ratio"]

    df, dropped = add_portable_features(df, RATE_Z_FLOOR_FRACTION, RATE_FLOOR_PPS)
    if dropped:
        print(f"[!] Dropping {dropped} rows with a non-positive sigma_r, sigma_h or mean_r "
              "(the portable features divide by them).")

    print("\n== Raw Class Distribution ==")
    print(df[LABEL_COL].value_counts().to_string())

    # Print Session Info & Validation ranges
    sessions_info = []
    for sess_id, sess_df in df.groupby("session_id"):
        label = sess_df[LABEL_COL].iloc[0]
        count = len(sess_df)
        duration = sess_df["timestamp"].max() - sess_df["timestamp"].min()
        min_rate = sess_df["ewma_rate"].min()
        max_rate = sess_df["ewma_rate"].max()
        min_entropy = sess_df["entropy"].min()
        max_entropy = sess_df["entropy"].max()
        
        sessions_info.append({
            "Session ID": sess_id,
            "Label": label,
            "Rows": count,
            "Duration (s)": round(duration, 1),
            "Rate Range": f"{min_rate:.1f} - {max_rate:.1f}",
            "Entropy Range": f"{min_entropy:.2f} - {max_entropy:.2f}"
        })
    print("\n== Detected Capture Sessions ==")
    print(pd.DataFrame(sessions_info).to_string(index=False))

    # Print per-class feature distribution to evaluate overlap. Percentiles
    # rather than min/max: a single outlier row makes two classes' ranges
    # overlap almost every time, and says nothing about whether the bulk of
    # their traffic actually looks alike.
    print("\n== Feature Distribution Per Class, p05/p25/p50/p75/p95 (Overlap Check) ==")
    overlap_cols = ["ewma_rate", "entropy", "dominant_ip_ratio", "dominant_rate", "proto_ratio"]
    for label in [0, 1, 2]:
        lbl_df = df[df[LABEL_COL] == label]
        if len(lbl_df) == 0:
            continue
        print(f"\n  Label {label} (n={len(lbl_df)}):")
        for col in overlap_cols:
            q = lbl_df[col].quantile([.05, .25, .5, .75, .95])
            print(f"    {col:<18} p05={q[.05]:>10.3f}  p25={q[.25]:>10.3f}  "
                  f"p50={q[.5]:>10.3f}  p75={q[.75]:>10.3f}  p95={q[.95]:>10.3f}")

    # 3. Leave-One-Session-Out (LOSO) evaluation, sweeping tree depth.
    # For each session, hold it out entirely, train on every OTHER session
    # (all labels), and test on the held-out one. A session is only a fair
    # fold if its label has >=2 sessions total, otherwise holding it out
    # leaves zero training examples of that class, which is a dataset-
    # coverage gap, not a real generalization test, and would just report a
    # meaningless 0.00. Random splitting / percentage-of-session splitting
    # both leak: consecutive windows share EWMA/Welford state, so the RF can
    # memorize a session's fingerprint instead of learning to generalize.
    #
    # max_depth is swept rather than fixed because the right value depends
    # entirely on how many independent sessions THIS dataset has per class,
    # with only two sessions of a class, a deep tree can memorize one
    # session's specific fingerprint and completely fail on the other (one
    # capture set here saw a held-out session collapse from ~1.00 to ~0.02
    # accuracy once the tree was allowed more than a couple of splits). A
    # hardcoded depth tuned on one capture set has no reason to suit a
    # different one, so this picks whatever depth LOSO says generalizes best
    # on the CSV actually loaded, every time the script runs.
    print("\n[+] Running Leave-One-Session-Out (LOSO) evaluation across candidate tree depths...")
    sessions_per_label = df.groupby(LABEL_COL)["session_id"].nunique()
    all_sessions = sorted(df["session_id"].unique())

    eligible_sessions = []
    for sess_id in all_sessions:
        label = df[df["session_id"] == sess_id][LABEL_COL].iloc[0]
        if sessions_per_label.get(label, 0) < 2:
            print(f"[!] Session {sess_id} (label {label}): SKIPPED, only session for this "
                  f"label, holding it out would leave zero training examples of it. "
                  f"Capture >=1 more independent session of label {label} to make this a fair fold.")
        else:
            eligible_sessions.append(sess_id)

    CANDIDATE_MAX_DEPTHS = resolve_candidate_depths(model_out)
    # Picking the strict-highest LOSO accuracy has no penalty for complexity,
    # the same failure shape already fixed once in this project for the
    # entropy floor and again for the Isolation Forest's contamination sweep:
    # an unconstrained criterion that looks like an optimum is often noise, a
    # handful of small folds pushing a deeper, more complex tree a fraction
    # of a point ahead of a shallower one that generalizes just as well. The
    # simplest depth within this tolerance of the best accuracy seen wins
    # instead. A starting point, not a proven value.
    ACCURACY_TOLERANCE = 0.005
    # Among the depths that tie on accuracy, the one whose held-out rows most
    # often clear the auto-labeling confidence threshold wins, within this
    # tolerance, and the simplest of those is taken. A starting point too.
    CONFIDENT_SHARE_TOLERANCE = 0.02
    best_depth = 5  # undocumented-data fallback if LOSO can't run at all below
    best_acc = -1.0
    cache_to_write = None
    sampled_folds = None
    best_fold_true, best_fold_pred, best_per_session = [], [], []

    if not eligible_sessions:
        print("[-] No label currently has >=2 sessions, LOSO cannot run yet. "
              "Every label needs at least one more independent session before tree depth "
              f"can be validated. Falling back to an UNVALIDATED default max_depth={best_depth}.")
    else:
        # Each fold's fit is independent of every other fold at a given
        # depth, so folds run concurrently instead of one after another.
        # Every fold still fits its own RandomForestClassifier(random_state=42)
        # on exactly the same train/test split as before: this only changes
        # wall-clock time, not which depth gets selected or any reported
        # number. n_jobs=-1 inside a single fit already saturates every
        # core, which is why running one fold at a time underused the
        # machine: 8 cores doing one fit's tree-building instead of several
        # smaller fits at once. FOLD_WORKERS caps how many folds run at
        # once; each fold's own forest gets FOLD_INNER_JOBS threads.
        FOLD_WORKERS = min(8, (os.cpu_count() or 4))
        FOLD_INNER_JOBS = max(1, (os.cpu_count() or 4) // FOLD_WORKERS)

        def _fit_one_fold(sess_id, depth):
            test_df = df[df["session_id"] == sess_id]
            train_df = df[df["session_id"] != sess_id]
            label = test_df[LABEL_COL].iloc[0]

            X_fold_train, y_fold_train = balance_classes(train_df[FEATURE_COLS], train_df[LABEL_COL])
            X_fold_test, y_fold_test = test_df[FEATURE_COLS], test_df[LABEL_COL]

            fold_clf = RandomForestClassifier(
                n_estimators=100, max_depth=depth, random_state=42, n_jobs=FOLD_INNER_JOBS
            )
            fold_clf.fit(X_fold_train, y_fold_train)
            fold_proba = fold_clf.predict_proba(X_fold_test)
            y_fold_pred = fold_clf.classes_[np.argmax(fold_proba, axis=1)]
            acc = (y_fold_pred == y_fold_test.values).mean()
            return sess_id, label, len(test_df), acc, y_fold_test.values, y_fold_pred, fold_proba, fold_clf.classes_

        # A single candidate means no sweep is running (a cached or fixed
        # depth), so its score only feeds the promotion gate. That score
        # uses a sample of the held out sessions, drawn at random,
        # FLOD_LOSO_FOLD_FRACTION of them, so the run does not grow with the session count.
        scored_sessions = eligible_sessions
        if len(CANDIDATE_MAX_DEPTHS) == 1:
            scored_sessions = hyperparam_cache.sample_sessions(df, eligible_sessions, LABEL_COL)
            if len(scored_sessions) < len(eligible_sessions):
                sampled_folds = len(scored_sessions)
                print(f"[+] Scoring {len(scored_sessions)} of {len(eligible_sessions)} held out "
                      "sessions (FLOD_LOSO_FOLD_FRACTION=1 scores all).")

        candidates = []  # (depth, overall_acc, confident_share, fold_true, fold_pred, per_session)
        for depth in CANDIDATE_MAX_DEPTHS:
            fold_results = joblib.Parallel(n_jobs=FOLD_WORKERS)(
                joblib.delayed(_fit_one_fold)(sess_id, depth) for sess_id in scored_sessions
            )

            fold_true, fold_pred, per_session, fold_probas = [], [], [], []
            fold_classes = None
            for sess_id, label, n, acc, y_true, y_pred, proba, classes in fold_results:
                per_session.append((sess_id, label, n, acc))
                fold_true.extend(y_true)
                fold_pred.extend(y_pred)
                fold_probas.append(proba)
                fold_classes = classes  # identical across folds, same label set every time

            overall_acc = float(np.mean(np.array(fold_true) == np.array(fold_pred)))
            share = confident_share(
                fold_true, np.vstack(fold_probas), fold_classes, AUTO_LABEL_CONFIDENCE_THRESHOLD
            )
            print(f"[+] max_depth={depth}: LOSO accuracy={overall_acc:.3f}, "
                  f"held-out rows correct at >={AUTO_LABEL_CONFIDENCE_THRESHOLD:.2f} confidence={share:.3f}")
            candidates.append((depth, overall_acc, share, fold_true, fold_pred, per_session))

        peak_acc = max(c[1] for c in candidates)
        best_depth, best_acc, best_share, best_fold_true, best_fold_pred, best_per_session = pick_depth(
            candidates, ACCURACY_TOLERANCE, CONFIDENT_SHARE_TOLERANCE
        )
        # The depth swept this run (a fast-path, single-candidate run included)
        # is cached once the model is promoted, so a rejected candidate leaves
        # no depth behind.
        cache_to_write = ("max_depth", best_depth)

        # A sampled score near a gate threshold cannot decide the gate, so
        # the remaining held out sessions are scored too and the figure
        # becomes the full evaluation.
        if sampled_folds and model_registry.needs_full_evaluation(model_out, best_acc):
            scored = set(scored_sessions)
            remaining = [s for s in eligible_sessions if s not in scored]
            print(f"[+] Sampled accuracy {best_acc:.3f} is near a gate threshold: "
                  f"scoring the other {len(remaining)} held out sessions too.")
            extra = joblib.Parallel(n_jobs=FOLD_WORKERS)(
                joblib.delayed(_fit_one_fold)(sess_id, best_depth) for sess_id in remaining
            )
            for sess_id, label, n, acc, y_true, y_pred, _proba, _classes in extra:
                best_per_session.append((sess_id, label, n, acc))
                best_fold_true.extend(y_true)
                best_fold_pred.extend(y_pred)
            best_acc = float(np.mean(np.array(best_fold_true) == np.array(best_fold_pred)))
            peak_acc = best_acc  # a single candidate, so the full figure is also its peak
            sampled_folds = None
            print(f"[+] Full LOSO accuracy={best_acc:.3f} over {len(eligible_sessions)} sessions.")

        print(f"\n[+] Peak LOSO accuracy {peak_acc:.3f}. Selected max_depth={best_depth} "
              f"(LOSO accuracy={best_acc:.3f}, {best_share:.1%} of held-out rows correct at "
              f">={AUTO_LABEL_CONFIDENCE_THRESHOLD:.2f} confidence): the simplest depth within "
              f"{ACCURACY_TOLERANCE:.1%} of the peak accuracy and {CONFIDENT_SHARE_TOLERANCE:.0%} of "
              "the best confident share, for the production model below. This "
              "was chosen fresh from the sessions currently in the CSV, a different or "
              "expanded capture set may select a different depth, so re-run this script "
              "(not just reuse this number) whenever sessions change.")
        print("\n== Per-Session Results at Selected Depth ==")
        for sess_id, label, n, acc in best_per_session:
            print(f"    Session {sess_id} (label {label}, {n} rows): accuracy={acc:.3f}")
        print("\n== LOSO Aggregate Classification Report (selected depth, all held-out folds combined) ==")
        print(classification_report(best_fold_true, best_fold_pred, target_names=["Normal (0)", "Flash Crowd (1)", "DDoS (2)"], zero_division=0))
        print("\n== LOSO Aggregate Confusion Matrix (selected depth) ==")
        print(confusion_matrix(best_fold_true, best_fold_pred))

    # 4. Final production model: train on ALL available data (every session),
    # balanced. This is a SEPARATE step from the LOSO evaluation above, LOSO
    # exists to tell you whether the approach generalizes, not to produce the
    # model you actually ship. Once LOSO results look acceptable, this is the
    # model that gets saved and deployed.
    print("\n[+] Training final production model on all available data...")
    X_all, y_all = balance_classes(df[FEATURE_COLS], df[LABEL_COL])
    print(f"[+] Balanced production training set size: {len(X_all)} rows.")
    print("\n== Balanced Training Class Distribution ==")
    print(y_all.value_counts().to_string())

    if len(X_all) < 100:
        print("[-] Warning: Dataset is very small. Classification results may be unreliable.")

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=best_depth,
        random_state=42,
        n_jobs=-1
    )
    clf.fit(X_all, y_all)
    print("[+] Model training complete.")

    # Feature Importances
    print("\n== Feature Importances (production model) ==")
    importances = clf.feature_importances_
    for col, imp in sorted(zip(FEATURE_COLS, importances), key=lambda x: x[1], reverse=True):
        print(f"  {col:<20} : {imp:.4f}")

    # Session-held-out permutation check, before the model on disk is
    # overwritten: the production model above saw every session, so it
    # can't be used for this without leaking. A fresh fit with the same
    # hyperparameters on a session split reports what the impurity
    # importances above can't: whether a feature's importance holds up on
    # a session this fit never saw at all.
    session_holdout_permutation_check(
        df, FEATURE_COLS, LABEL_COL,
        lambda: RandomForestClassifier(n_estimators=100, max_depth=best_depth, random_state=42, n_jobs=-1),
    )

    # 5. Save Model
    print(f"\n[+] Saving trained model to: {model_out}")
    promoted = model_registry.promote_if_passes(clf, model_out, {
        "script": "train.py", "rows": int(len(df)), "csv_rows": csv_rows,
        "max_depth": int(best_depth),
        "loso_acc": float(best_acc) if best_acc >= 0 else None,
        "sampled_folds": sampled_folds,
    })
    if promoted and cache_to_write:
        hyperparam_cache.write_cached(model_out, *cache_to_write)
    print("[+] Done!")

if __name__ == "__main__":
    main()
