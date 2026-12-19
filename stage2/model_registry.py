"""Saves a trained model so a failed or interrupted run never leaves a
half written file at the deployed path.

The model is written to a temporary file beside the target and renamed over
it. The previous model is kept as `<model>.prev`, and a `<model>.meta.json`
sidecar records when and from what the current one was trained.
"""
import json
import os
import shutil
import time

import joblib


def prev_path_for(model_path):
    return f"{model_path}.prev"


def meta_path_for(model_path):
    return f"{model_path}.meta.json"


def promote_model(model, model_path, meta=None):
    """Writes model to model_path atomically, keeping the old file as .prev.
    Returns the metadata dict that was stored."""
    tmp = f"{model_path}.tmp"
    try:
        joblib.dump(model, tmp)
        if os.path.isfile(model_path):
            shutil.copy2(model_path, prev_path_for(model_path))
        os.replace(tmp, model_path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

    record = {"trained_at": time.time()}
    record.update(meta or {})
    meta_tmp = f"{meta_path_for(model_path)}.tmp"
    with open(meta_tmp, "w") as f:
        json.dump(record, f)
    os.replace(meta_tmp, meta_path_for(model_path))
    return record


def read_meta(model_path):
    """The stored metadata, or None when absent or unreadable."""
    try:
        with open(meta_path_for(model_path)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def rollback(model_path):
    """Restores the previous model over the current one. False when there is
    no previous model to restore."""
    prev = prev_path_for(model_path)
    if not os.path.isfile(prev):
        return False
    os.replace(prev, model_path)
    return True
