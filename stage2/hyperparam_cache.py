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
import hashlib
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
    label's share. Every label keeps at least one fold. Within a label the
    sessions with the lowest hash of their key are taken, so a session
    chosen once stays chosen as more sessions arrive, and a candidate and the
    model it replaces are mostly scored on the same sessions. Use a key that
    does not change when sessions are added, such as the session's start time.
    session_labels maps key to label; returns the chosen keys sorted."""
    keys = sorted(session_labels)
    if max_folds <= 0 or len(keys) <= max_folds:
        return keys
    by_label = {}
    for key in keys:
        by_label.setdefault(session_labels[key], []).append(key)
    chosen = []
    for members in by_label.values():
        want = max(1, round(max_folds * len(members) / len(keys)))
        ranked = sorted(members, key=lambda k: hashlib.sha256(repr(k).encode()).hexdigest())
        chosen.extend(ranked[:want])
    return sorted(chosen)


def sample_sessions(df, eligible_sessions, label_col):
    """sample_folds over a training frame: sessions are keyed by their start
    time, which stays the same when later captures renumber the session ids.
    Returns the chosen session ids."""
    start = df.groupby("session_id")["timestamp"].min()
    label = df.groupby("session_id")[label_col].first()
    by_start = {float(start[s]): s for s in eligible_sessions}
    labels = {float(start[s]): int(label[s]) for s in eligible_sessions}
    chosen = sample_folds(labels, resolve_max_folds())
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
