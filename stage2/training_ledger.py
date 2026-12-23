"""Bookkeeping for what gets merged into the training CSV.

The CSV keeps its 13 column format. Each merge appends one entry to
`<training csv>.ledger.json` (when, how many rows per label, the sigma_h and
sigma_r medians, and how many rows an operator labelled by hand). The ledger
also feeds two merge time warnings: a batch captured under a different sigma
floor regime than the existing set, and a class falling below a minimum share.
"""
import csv
import hashlib
import json
import os
import re
import statistics
import time

import config

# Column positions in the 13 column capture format.
SIGMA_H_COL = 4
SIGMA_R_COL = 5
TIMESTAMP_COL = 11
LABEL_COL = 12

# Starting points, not proven values: override with the environment.
DEFAULT_REGIME_TOLERANCE = 0.5
DEFAULT_MIN_CLASS_SHARE = 0.15
MIN_ROWS_FOR_REGIME_CHECK = 100
MAX_LEDGER_ENTRIES = 1000


def _env_float(name, default):
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


DEFAULT_TUNING_FILE = "/etc/ddos_stage1/tuning.env"
TUNING_FILE_MAX_BYTES = 65536
TAG_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")


def current_tuning_tag():
    """The tuning tag in force. A FLOD_TUNING_TAG line in the sensor's tuning
    file (written by scripts/calibrate.py) wins, since it follows the sensor's
    live tuning. Otherwise the FLOD_TUNING_TAG environment variable (set by
    install.sh or update.sh --tuning-tag), otherwise an empty string."""
    path = os.environ.get("FLOD_TUNING_FILE", DEFAULT_TUNING_FILE)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as f:
            text = f.read(TUNING_FILE_MAX_BYTES).decode("utf-8", "replace")
        for line in text.splitlines():
            if line.startswith("FLOD_TUNING_TAG="):
                tag = line.split("=", 1)[1].strip()
                if TAG_PATTERN.match(tag):
                    return tag
    except OSError:
        pass
    tag = os.environ.get("FLOD_TUNING_TAG", "").strip()
    return tag if TAG_PATTERN.match(tag) else ""


def last_ledger_tag(training_csv):
    entries = _read_json(ledger_path_for(training_csv), [])
    if isinstance(entries, list) and entries:
        return str(entries[-1].get("tuning_tag", ""))
    return ""


def tag_warning(training_csv):
    """A message when the tuning tag now in force differs from the one on the
    most recent merge. Silent when either side has no tag."""
    now, before = current_tuning_tag(), last_ledger_tag(training_csv)
    if now and before and now != before:
        return (f"The tuning tag is {now} but the last merge was captured under "
                f"{before}. Rows from the two tunings differ in sigma_h and sigma_r.")
    return None


def ledger_path_for(training_csv):
    return f"{training_csv}.ledger.json"


def operator_counter_path():
    return f"{config.AUTO_LABELED_CSV_PATH}.operator.json"


def _read_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def _floats(rows, col):
    out = []
    for r in rows:
        try:
            out.append(float(r[col]))
        except (IndexError, ValueError):
            continue
    return out


def summarize_batch(rows):
    labels = {}
    for r in rows:
        if len(r) > LABEL_COL:
            labels[r[LABEL_COL]] = labels.get(r[LABEL_COL], 0) + 1
    stamps = _floats(rows, TIMESTAMP_COL)
    sh = _floats(rows, SIGMA_H_COL)
    sr = _floats(rows, SIGMA_R_COL)
    return {
        "rows": len(rows),
        "label_counts": labels,
        "ts_min": min(stamps) if stamps else None,
        "ts_max": max(stamps) if stamps else None,
        "sigma_h_median": statistics.median(sh) if sh else None,
        "sigma_r_median": statistics.median(sr) if sr else None,
    }


def regime_warning(existing_rows, batch_rows):
    """A message when the batch's sigma_h or sigma_r median differs from the
    existing set's by more than FLOD_REGIME_TOLERANCE (relative), else None.
    Skipped when the existing set is too small to compare against."""
    if len(existing_rows) < MIN_ROWS_FOR_REGIME_CHECK or not batch_rows:
        return None
    tolerance = _env_float("FLOD_REGIME_TOLERANCE", DEFAULT_REGIME_TOLERANCE)
    problems = []
    for name, col in (("sigma_h", SIGMA_H_COL), ("sigma_r", SIGMA_R_COL)):
        old = _floats(existing_rows, col)
        new = _floats(batch_rows, col)
        if not old or not new:
            continue
        old_m, new_m = statistics.median(old), statistics.median(new)
        base = max(abs(old_m), 1e-9)
        if abs(new_m - old_m) / base > tolerance:
            problems.append(f"{name} median {new_m:.4g} against {old_m:.4g} in the training set")
    if not problems:
        return None
    return ("This batch looks captured under different sigma floors ("
            + "; ".join(problems) + "). Check the floors before training on it.")


def class_share_warning(label_counts):
    """A message when any class falls below FLOD_MIN_CLASS_SHARE of the rows,
    else None."""
    total = sum(label_counts.values())
    if total == 0:
        return None
    floor = _env_float("FLOD_MIN_CLASS_SHARE", DEFAULT_MIN_CLASS_SHARE)
    names = {"0": "Normal", "1": "Flash Crowd", "2": "DDoS"}
    low = []
    for label, name in names.items():
        share = label_counts.get(label, 0) / total
        if share < floor:
            low.append(f"{name} {share:.0%}")
    if not low:
        return None
    return f"After this merge a class is under {floor:.0%} of the set: " + ", ".join(low) + "."


def note_operator_rows(count):
    """Counts rows an operator labelled by hand into the staged file."""
    path = operator_counter_path()
    current = _read_json(path, {}).get("rows", 0)
    _write_json(path, {"rows": int(current) + int(count)})


def take_operator_rows():
    """Returns the staged operator labelled row count and resets it."""
    path = operator_counter_path()
    count = int(_read_json(path, {}).get("rows", 0))
    if os.path.exists(path):
        os.remove(path)
    return count


def batch_sha256(rows):
    h = hashlib.sha256()
    for r in rows:
        h.update(",".join(str(v) for v in r).encode("utf-8", "replace"))
        h.update(b"\n")
    return h.hexdigest()


def archive_batch(training_csv, batch_rows, tier):
    """Keeps the batch exactly as received in `<training csv>.batches/<tier>/`,
    one read only file named by time and checksum. The same batch is archived
    once per tier. Returns the file name, or None when it could not be written."""
    digest = batch_sha256(batch_rows)
    directory = os.path.join(f"{training_csv}.batches", tier)
    try:
        os.makedirs(directory, mode=0o755, exist_ok=True)
        for name in os.listdir(directory):
            if name.endswith(f"_{digest[:16]}.csv"):
                return name
        name = f"{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}_{digest[:16]}.csv"
        fd = os.open(os.path.join(directory, name),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
        with os.fdopen(fd, "w", newline="") as f:
            csv.writer(f).writerows(batch_rows)
        return name
    except OSError:
        return None


def record_merge(training_csv, batch_rows, operator_rows=0,
                 label_source="auto_label_review", reviewer="", forced=False,
                 findings=(), archive=None):
    entry = summarize_batch(batch_rows)
    entry["merged_at"] = time.time()
    entry["batch_sha256"] = batch_sha256(batch_rows)
    entry["sensor_version"] = config.VERSION
    entry["label_source"] = label_source
    entry["reviewer"] = reviewer
    entry["forced"] = bool(forced)
    entry["findings"] = [f["name"] for f in findings]
    entry["archive"] = archive
    entry["tuning_tag"] = current_tuning_tag()
    entry["operator_labelled_rows"] = min(int(operator_rows), len(batch_rows))
    path = ledger_path_for(training_csv)
    entries = _read_json(path, [])
    if not isinstance(entries, list):
        entries = []
    entries.append(entry)
    _write_json(path, entries[-MAX_LEDGER_ENTRIES:])
    return entry
