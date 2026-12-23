"""Saves a trained model so a failed or interrupted run never leaves a
half written file at the deployed path.

The model is written to a temporary file beside the target and renamed over
it. The previous model is kept as `<model>.prev`, and a `<model>.meta.json`
sidecar records when and from what the current one was trained.
"""
import hashlib
import json
import os
import shutil
import time

import joblib

import portable_features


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
        digest = file_sha256(tmp)
        if os.path.isfile(model_path):
            shutil.copy2(model_path, prev_path_for(model_path))
        os.replace(tmp, model_path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)

    record = {"trained_at": time.time(), "feature_set": portable_features.feature_set_from_env()}
    record.update(meta or {})
    record["sha256"] = digest
    _write_meta(model_path, record)
    update_manifest(model_path, record)
    return record


MANIFEST_NAME = "models.manifest.json"
MANIFEST_MAX_BYTES = 65536


def manifest_path_for(model_path):
    return os.path.join(os.path.dirname(os.path.abspath(model_path)), MANIFEST_NAME)


def read_manifest(model_path):
    """The manifest's model entries as a dict keyed by file name, or None when
    absent or unreadable. Opened without following a symlink."""
    try:
        fd = os.open(manifest_path_for(model_path), os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            models = json.loads(f.read(MANIFEST_MAX_BYTES)).get("models")
    except (OSError, ValueError, AttributeError):
        return None
    return models if isinstance(models, dict) else None


def update_manifest(model_path, record):
    """Sets this model's entry in the directory's manifest and rewrites the
    file atomically."""
    models = read_manifest(model_path) or {}
    models[os.path.basename(model_path)] = {
        "sha256": record.get("sha256"),
        "feature_set": record.get("feature_set"),
        "trained_at": record.get("trained_at"),
    }
    path = manifest_path_for(model_path)
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump({"models": models}, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


_load_results = {}


def record_load(model_path, error=None):
    """Remember whether Stage 2 loaded this model, and why not if it did not."""
    _load_results[model_path] = None if error is None else str(error)[:200]


def load_result(model_path):
    """`None` when Stage 2 has not tried this model, otherwise a dict with
    `loaded` and `error`."""
    if model_path not in _load_results:
        return None
    error = _load_results[model_path]
    return {"loaded": error is None, "error": error}


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def integrity_status(model_path):
    """What the dashboard shows for one model: `missing`, `unverified` (no
    recorded checksum), `verified` (the file matches its metadata and, when
    present, the manifest) or `mismatch`. Reads the file, so call it from a
    page load and not from a hot path."""
    if not os.path.isfile(model_path):
        return {"state": "missing", "sha256": None, "trained_at": None, "manifest": "no manifest"}
    meta = read_meta(model_path) or {}
    manifest = read_manifest(model_path)
    entry = (manifest or {}).get(os.path.basename(model_path))
    manifest_state = "no manifest" if manifest is None else ("listed" if entry else "not listed")
    recorded = meta.get("sha256")
    manifest_sha = entry.get("sha256") if isinstance(entry, dict) else None
    actual = file_sha256(model_path)
    if recorded is None and manifest_sha is None:
        state = "unverified"
    elif (recorded is not None and recorded != actual) or (manifest_sha is not None and manifest_sha != actual):
        state = "mismatch"
    else:
        state = "verified"
    return {"state": state, "sha256": actual, "trained_at": meta.get("trained_at"), "manifest": manifest_state}


def _write_meta(model_path, record):
    meta_tmp = f"{meta_path_for(model_path)}.tmp"
    with open(meta_tmp, "w") as f:
        json.dump(record, f)
    os.replace(meta_tmp, meta_path_for(model_path))


def read_meta(model_path):
    """The stored metadata, or None when absent or unreadable."""
    try:
        with open(meta_path_for(model_path)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def feature_set_mismatch(model_path, expected):
    """A message when the model's recorded feature set differs from expected,
    otherwise None. A model with no recorded feature set (trained before the
    field existed) is not refused."""
    recorded = (read_meta(model_path) or {}).get("feature_set")
    if recorded is None or recorded == expected:
        return None
    return (f"'{model_path}' was trained with the '{recorded}' feature set but "
            f"FLOD_FEATURE_SET is '{expected}'")


def rollback(model_path):
    """Restores the previous model over the current one. False when there is
    no previous model to restore."""
    prev = prev_path_for(model_path)
    if not os.path.isfile(prev):
        return False
    os.replace(prev, model_path)
    record = read_meta(model_path)
    if record is not None:
        record["sha256"] = file_sha256(model_path)
        _write_meta(model_path, record)
        update_manifest(model_path, record)
    return True


# Starting points, not proven values: override with the environment.
DEFAULT_GATE_TOLERANCE = 0.02
DEFAULT_GATE_FLOOR = 0.90


def _env_float(name, default):
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


DEFAULT_GATE_SAMPLE_MARGIN = 0.04


def needs_full_evaluation(model_path, loso_acc):
    """True when an accuracy scored on a sample of the held out sessions lies
    within FLOD_GATE_SAMPLE_MARGIN of a gate threshold (the floor, or the
    deployed accuracy less the tolerance). A sample varies by a few points
    between draws (about 3 on the lab set), so a figure that close cannot
    decide the gate and the caller scores every session instead. A deployed
    accuracy that was itself sampled widens the band by the same margin. A
    figure clear of both thresholds is decisive and needs no rescoring."""
    if os.environ.get("FLOD_SKIP_GATE") == "1" or not os.path.isfile(model_path):
        return False
    if loso_acc is None or loso_acc < 0:
        return False
    margin = _env_float("FLOD_GATE_SAMPLE_MARGIN", DEFAULT_GATE_SAMPLE_MARGIN)
    floor = _env_float("FLOD_GATE_FLOOR", DEFAULT_GATE_FLOOR)
    if abs(loso_acc - floor) < margin:
        return True
    prev = read_meta(model_path) or {}
    prev_acc = prev.get("loso_acc")
    if prev_acc is None:
        return False
    limit = prev_acc - _env_float("FLOD_GATE_TOLERANCE", DEFAULT_GATE_TOLERANCE)
    band = margin * (2 if prev.get("sampled_folds") else 1)
    return abs(loso_acc - limit) < band


def gate_decision(model_path, loso_acc):
    """(passes, reason) for a candidate with the given session held out
    accuracy. A candidate passes when it clears FLOD_GATE_FLOOR and is within
    FLOD_GATE_TOLERANCE of the deployed model's recorded accuracy. A missing
    figure (unmeasured candidate, or no deployed metadata) passes, and so does
    any candidate when no model is deployed yet. FLOD_SKIP_GATE=1 disables the
    gate."""
    if os.environ.get("FLOD_SKIP_GATE") == "1":
        return True, "gate skipped by FLOD_SKIP_GATE"
    if not os.path.isfile(model_path):
        return True, "no deployed model to protect"
    if loso_acc is None or loso_acc < 0:
        return True, "candidate accuracy not measured"
    floor = _env_float("FLOD_GATE_FLOOR", DEFAULT_GATE_FLOOR)
    tolerance = _env_float("FLOD_GATE_TOLERANCE", DEFAULT_GATE_TOLERANCE)
    if loso_acc < floor:
        return False, f"accuracy {loso_acc:.3f} is below the floor {floor:.3f}"
    prev = read_meta(model_path) or {}
    prev_acc = prev.get("loso_acc")
    if prev_acc is None:
        return True, "no deployed accuracy on record"
    if loso_acc < prev_acc - tolerance:
        return False, (f"accuracy {loso_acc:.3f} is more than {tolerance:.3f} "
                       f"below the deployed {prev_acc:.3f}")
    return True, f"accuracy {loso_acc:.3f} against deployed {prev_acc:.3f}"


DEFAULT_GATE_BENIGN_CAP = 0.05
DEFAULT_GATE_OUTLIER_TOLERANCE = 0.10


def outlier_gate_decision(model_path, benign_rate, ddos_rate):
    """(passes, reason) for an Isolation Forest candidate. Accuracy does not
    apply to it, so the gate uses the two outlier rates measured on the
    training set: the benign rate must not exceed FLOD_GATE_BENIGN_CAP, and the
    DDoS rate must not fall more than FLOD_GATE_OUTLIER_TOLERANCE below the
    deployed model's recorded figure. Passes when no model is deployed yet or
    a rate is not measured. FLOD_SKIP_GATE=1 disables the gate."""
    if os.environ.get("FLOD_SKIP_GATE") == "1":
        return True, "gate skipped by FLOD_SKIP_GATE"
    if not os.path.isfile(model_path):
        return True, "no deployed model to protect"
    cap = _env_float("FLOD_GATE_BENIGN_CAP", DEFAULT_GATE_BENIGN_CAP)
    tolerance = _env_float("FLOD_GATE_OUTLIER_TOLERANCE", DEFAULT_GATE_OUTLIER_TOLERANCE)
    if benign_rate is not None and benign_rate > cap:
        return False, f"benign outlier rate {benign_rate:.1%} is above the cap {cap:.1%}"
    prev_ddos = (read_meta(model_path) or {}).get("ddos_outlier_rate")
    if ddos_rate is not None and prev_ddos is not None and ddos_rate < prev_ddos - tolerance:
        return False, (f"DDoS outlier rate {ddos_rate:.1%} is more than {tolerance:.0%} "
                       f"below the deployed {prev_ddos:.1%}")
    return True, "outlier rates within the gate"


def promote_if_passes(model, model_path, meta):
    """Runs the gate, then saves. A candidate carrying "benign_outlier_rate"
    is gated on outlier rates (Isolation Forest), any other on
    meta["loso_acc"]. Returns True when the candidate was saved. A rejected
    candidate leaves the deployed model and its metadata unchanged."""
    if "benign_outlier_rate" in meta:
        ok, reason = outlier_gate_decision(
            model_path, meta.get("benign_outlier_rate"), meta.get("ddos_outlier_rate"))
    else:
        ok, reason = gate_decision(model_path, meta.get("loso_acc"))
    if not ok:
        print(f"[-] Candidate not promoted: {reason}. Deployed model left in place.")
        return False
    promote_model(model, model_path, meta)
    print(f"[+] Candidate promoted: {reason}.")
    return True
