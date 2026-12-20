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
import json
import os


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


DEFAULT_MAX_FOLDS = 100


def resolve_max_folds():
    """Most held out sessions a reuse run scores. FLOD_LOSO_MAX_FOLDS
    overrides the default (100, a starting point, not a proven value); 0 or a
    negative value scores every session."""
    raw = os.environ.get("FLOD_LOSO_MAX_FOLDS")
    if raw is None:
        return DEFAULT_MAX_FOLDS
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_MAX_FOLDS


def sample_folds(session_labels, max_folds):
    """Pick at most max_folds sessions to hold out, in proportion to each
    label's share and spread evenly across that label's sessions in id order
    (ids follow capture time). Every label keeps at least one fold. The pick
    is deterministic, so two runs on the same sessions score the same folds.
    session_labels maps session id to label; returns the chosen ids sorted."""
    ids = sorted(session_labels)
    if max_folds <= 0 or len(ids) <= max_folds:
        return ids
    by_label = {}
    for sid in ids:
        by_label.setdefault(session_labels[sid], []).append(sid)
    chosen = []
    for sessions in by_label.values():
        want = max(1, round(max_folds * len(sessions) / len(ids)))
        want = min(want, len(sessions))
        step = len(sessions) / want
        chosen.extend(sessions[int(i * step + step / 2)] for i in range(want))
    return sorted(chosen)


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
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)
