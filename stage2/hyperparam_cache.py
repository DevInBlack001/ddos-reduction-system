"""Persists a swept hyperparameter choice next to its model file, so a
routine retrain reuses the last cycle's choice instead of resweeping from
scratch every time.

The retrain timer (scripts/install.sh's ddos-stage2-retrain.service) runs
train.py, train_isolation_forest.py and train_second_model.py on every
cycle. Each one sweeps a small grid of candidates via LOSO or a held-out
split, and that sweep's cost scales with the training set, which only
grows over time as more captures land in it. Resweeping unattended on
every cycle made retrain wall time grow without bound; this cache makes
every cycle after the first a single fit at the already-chosen value
instead, unless FLOD_FORCE_RESWEEP=1 asks for a fresh sweep.
"""
import random
import json
import os
import tempfile


def cache_path_for(model_path):
    return f"{model_path}.hyperparams.json"


def read_cached(model_path, key):
    """None when there is nothing usable to reuse: no cache file yet, a
    corrupt one, a missing key, or FLOD_FORCE_RESWEEP=1 asking to ignore it.
    Callers treat None as "sweep fresh"."""
    if os.environ.get("FLOD_FORCE_RESWEEP") == "1":
        return None
    path = cache_path_for(model_path)
    if not os.path.isfile(path):
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    return data.get(key)


DEFAULT_FOLD_FRACTION = 0.25


def resolve_fold_fraction():
    """Share of the held out sessions a reuse run scores. FLOD_LOSO_FOLD_FRACTION
    sets it (0.25 by default, a starting point, not a proven value); 1 or more
    scores every session."""
    raw = os.environ.get("FLOD_LOSO_FOLD_FRACTION")
    if raw is None:
        return DEFAULT_FOLD_FRACTION
    try:
        value = float(raw)
    except ValueError:
        return DEFAULT_FOLD_FRACTION
    return value if value > 0 else DEFAULT_FOLD_FRACTION


def resolve_max_folds():
    """Optional ceiling on the sessions scored, applied after the fraction.
    FLOD_LOSO_MAX_FOLDS sets it; 0 or unset means no ceiling."""
    raw = os.environ.get("FLOD_LOSO_MAX_FOLDS")
    if raw is None:
        return 0
    try:
        return max(int(raw), 0)
    except ValueError:
        return 0


def resolve_seed():
    """Seed for the session draw. FLOD_LOSO_SEED repeats an earlier draw;
    otherwise every run draws fresh."""
    raw = os.environ.get("FLOD_LOSO_SEED")
    if raw is not None:
        try:
            return int(raw)
        except ValueError:
            pass
    return random.SystemRandom().randrange(2**32)


def sample_folds(session_labels, fraction, max_folds=0, seed=None):
    """Randomly pick the sessions to hold out: `fraction` of each label's
    sessions (at least one per label), then at most max_folds in total when
    that is set. Each run draws its own sample unless a seed is given.
    session_labels maps key to label; returns the chosen keys sorted."""
    keys = sorted(session_labels)
    if fraction >= 1 and max_folds <= 0:
        return keys
    rng = random.Random(seed)
    by_label = {}
    for key in keys:
        by_label.setdefault(session_labels[key], []).append(key)
    want = {label: max(1, round(min(fraction, 1.0) * len(m))) for label, m in by_label.items()}
    if max_folds > 0 and sum(want.values()) > max_folds:
        scale = max_folds / sum(want.values())
        want = {label: max(1, round(n * scale)) for label, n in want.items()}
    chosen = []
    for label, members in by_label.items():
        chosen.extend(rng.sample(members, min(want[label], len(members))))
    return sorted(chosen)


def sample_sessions(df, eligible_sessions, label_col):
    """sample_folds over a training frame: sessions are keyed by their start
    time. Prints the seed so a draw can be repeated with FLOD_LOSO_SEED.
    Returns the chosen session ids."""
    start = df.groupby("session_id")["timestamp"].min()
    label = df.groupby("session_id")[label_col].first()
    by_start = {float(start[s]): s for s in eligible_sessions}
    labels = {float(start[s]): int(label[s]) for s in eligible_sessions}
    seed = resolve_seed()
    chosen = sample_folds(labels, resolve_fold_fraction(), resolve_max_folds(), seed)
    if len(chosen) < len(labels):
        print(f"[+] Session draw seed {seed} (set FLOD_LOSO_SEED={seed} to repeat it).")
    return sorted(by_start[k] for k in chosen)


def write_cached(model_path, key, value):
    path = cache_path_for(model_path)
    data = {}
    if os.path.isfile(path):
        try:
            with open(path) as f:
                data = json.load(f)
        except (OSError, ValueError):
            data = {}
    data[key] = value
    fd, tmp = tempfile.mkstemp(
        dir=os.path.dirname(os.path.abspath(path)), prefix=os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
