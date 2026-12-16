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
