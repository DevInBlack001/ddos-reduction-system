"""
auto_label_review.py: the dashboard's review queue for auto_label.py's
staged output.

Nothing here writes into the real training CSV on its own; every run of
auto_label.py only stages rows into config.AUTO_LABELED_CSV_PATH, same as
before this file existed. This adds the last step, an operator reviewing
and either merging that staged file into config.TRAINING_CSV_PATH or
discarding it, from the dashboard instead of the terminal.
"""

import csv
import logging
import os
import time

from fastapi import APIRouter, HTTPException, Request

import config
import db
import training_ledger
from auth import get_session_username
import training_screens
from auto_label import BASE_CSV_HEADER, _read_rows, _read_training_csv, _rewrite_csv
from storage import _atomic_write
from training_balance import plan_ddos_trim, trim_ddos_sessions

router = APIRouter()

# Bounds how many staged rows the review page loads into memory and
# renders at once. The queue itself is already bounded by
# config.AUTO_LABEL_MAX_QUEUE_ROWS; this is a second, independent cap on
# what one review request returns, so a very large queue still gives a
# fast, boundable response.
REVIEW_ROW_LIMIT = 500


@router.get("/api/auto-label/runs")
def list_pending_runs():
    """Unresolved auto_label.py runs, newest first, for the dashboard's
    alert list. All resolve together on the next merge or discard, since
    they all point at the same shared staging file."""
    conn = db.connect()
    try:
        rows = conn.execute(
            "SELECT id, timestamp, rows_labeled FROM auto_label_runs"
            " WHERE resolved = 0 ORDER BY timestamp DESC"
        ).fetchall()
    finally:
        conn.close()
    return {
        "runs": [{"id": r[0], "timestamp": r[1], "rows_labeled": r[2]} for r in rows],
        "training_csv_configured": bool(config.TRAINING_CSV_PATH),
    }


CORRELATION_ROW_LIMIT = 200000
CORRELATION_SKIP_COLS = {"timestamp", "label"}


def pearson_matrix(columns):
    """Pearson correlation between every pair of equal length columns. A column
    with no spread correlates with nothing and reads None."""
    stats = []
    for col in columns:
        n = len(col)
        mean = sum(col) / n if n else 0.0
        var = sum((v - mean) ** 2 for v in col)
        stats.append((mean, var ** 0.5))
    size = len(columns)
    out = [[None] * size for _ in range(size)]
    for i in range(size):
        for j in range(i, size):
            mi, si = stats[i]
            mj, sj = stats[j]
            if si == 0 or sj == 0:
                value = 1.0 if i == j and si else None
            else:
                cov = sum((a - mi) * (b - mj) for a, b in zip(columns[i], columns[j]))
                value = max(-1.0, min(1.0, cov / (si * sj)))
            out[i][j] = out[j][i] = None if value is None else round(value, 3)
    return out


@router.get("/api/training/correlation")
def training_correlation(label: int = -1):
    """Feature correlation over the training set, all rows or one label
    (0 Normal, 1 Flash Crowd, 2 DDoS)."""
    if not config.TRAINING_CSV_PATH:
        return {"configured": False, "features": [], "matrix": [], "rows": 0}
    try:
        header, rows = _read_training_csv(config.TRAINING_CSV_PATH)
    except (OSError, ValueError):
        raise HTTPException(status_code=500, detail="The training set could not be read.")
    if header is None:
        return {"configured": True, "features": [], "matrix": [], "rows": 0}
    if "label" in header and label in (0, 1, 2):
        li = header.index("label")
        rows = [r for r in rows if len(r) > li and r[li].strip() == str(label)]
    rows = rows[-CORRELATION_ROW_LIMIT:]
    names = [h for h in header if h not in CORRELATION_SKIP_COLS]
    columns = []
    for name in names:
        idx = header.index(name)
        col = []
        for r in rows:
            try:
                col.append(float(r[idx]))
            except (ValueError, IndexError):
                col.append(0.0)
        columns.append(col)
    if not rows or not names:
        return {"configured": True, "features": names, "matrix": [], "rows": len(rows)}
    return {"configured": True, "features": names, "matrix": pearson_matrix(columns), "rows": len(rows)}


@router.get("/api/models/integrity")
def model_integrity():
    """Whether each deployed model still matches its recorded checksum."""
    import model_registry
    models = [
        ("Random forest", config.MODEL_PATH),
        ("Second model", config.SECOND_MODEL_PATH),
        ("Isolation forest", config.IF_MODEL_PATH),
    ]
    out = []
    for name, path in models:
        status = model_registry.integrity_status(path)
        load = model_registry.load_result(path)
        out.append({
            "name": name,
            "state": status["state"],
            "loaded": None if load is None else load["loaded"],
            "load_error": None if load is None else load["error"],
            "sha256": (status["sha256"] or "")[:12],
            "trained_at": status["trained_at"],
            "manifest": status["manifest"],
        })
    return {"models": out}


@router.get("/api/auto-label/review")
def review_staged_rows(offset: int = 0, limit: int = REVIEW_ROW_LIMIT):
    """One page of the staged file, at most REVIEW_ROW_LIMIT rows. Every
    unresolved run in auto_label_runs points at this same file, so there
    is nothing to distinguish per-run; reviewing any one alert means
    reviewing all of it."""
    if offset < 0:
        raise HTTPException(status_code=400, detail="offset must not be negative.")
    limit = max(1, min(limit, REVIEW_ROW_LIMIT))

    header, rows, _ = _read_rows(config.AUTO_LABELED_CSV_PATH)
    if header is None:
        return {
            "header": BASE_CSV_HEADER, "rows": [], "total_rows": 0, "offset": 0,
            "limit": limit, "has_prev": False, "has_next": False, "truncated": False,
        }

    total = len(rows)
    page = rows[offset:offset + limit]
    return {
        "header": header,
        "rows": page,
        "total_rows": total,
        "offset": offset,
        "limit": limit,
        "has_prev": offset > 0,
        "has_next": offset + len(page) < total,
        "truncated": total > len(page),
    }


@router.post("/api/auto-label/merge")
def merge_staged_rows(request: Request, force: bool = False):
    """The reviewer recorded for a merge is the signed in account, never a
    value the client supplies."""
    return merge_batch(force=force, reviewer=get_session_username(request))


def merge_batch(force: bool = False, reviewer: str = ""):
    """Append every staged row into config.TRAINING_CSV_PATH, then clear
    the staged file and resolve every pending run. All or nothing: if the
    append fails, the staged file is left untouched rather than partially
    cleared. A batch the poisoning screens reject stays staged and the call
    returns 409 unless force is set."""
    if not config.TRAINING_CSV_PATH:
        raise HTTPException(
            status_code=400,
            detail="TRAINING_CSV_PATH is not configured. Set it (the same "
                   "--training-csv value install.sh/update.sh take for the "
                   "retrain timer) before merging from the dashboard.",
        )

    header, staged_rows, _ = _read_rows(config.AUTO_LABELED_CSV_PATH)
    if header is None or not staged_rows:
        raise HTTPException(status_code=400, detail="Nothing staged to merge.")

    target_header, target_rows = _read_training_csv(config.TRAINING_CSV_PATH)
    if target_header is None:
        target_header = BASE_CSV_HEADER
        target_rows = []

    merged_count = len(staged_rows)
    findings = training_screens.screen_batch(target_rows, staged_rows)
    rejected = [f for f in findings if f["severity"] == "reject"]
    if rejected and not force:
        training_ledger.archive_batch(config.TRAINING_CSV_PATH, staged_rows, "rejected")
        raise HTTPException(
            status_code=409,
            detail="The staged batch was refused: "
                   + " ".join(f["message"] for f in rejected)
                   + " Review or discard it, or merge with force.",
        )
    warnings = [f["message"] for f in findings if f["severity"] == "warn"] + [w for w in (
        training_ledger.tag_warning(config.TRAINING_CSV_PATH),
        training_ledger.regime_warning(target_rows, staged_rows),
        training_ledger.class_share_warning(
            training_ledger.summarize_batch(target_rows + staged_rows)["label_counts"]),
    ) if w]
    _atomic_write(
        config.TRAINING_CSV_PATH,
        lambda f: _write_csv(f, target_header, target_rows + staged_rows),
    )
    _rewrite_csv(config.AUTO_LABELED_CSV_PATH, BASE_CSV_HEADER, [])
    _resolve_all_runs()
    try:
        training_ledger.record_merge(
            config.TRAINING_CSV_PATH, staged_rows, training_ledger.take_operator_rows(),
            label_source="auto_label_review", reviewer=reviewer,
            forced=bool(rejected), findings=findings,
            archive=training_ledger.archive_batch(
                config.TRAINING_CSV_PATH, staged_rows, "trusted"))
    except OSError as e:
        logging.error(f"[-] Could not write the merge ledger: {e}")
    for w in warnings:
        logging.warning(f"[!] Merge: {w}")

    logging.warning(
        f"[+] Dashboard merge: {merged_count} row(s) appended into "
        f"{config.TRAINING_CSV_PATH} from {config.AUTO_LABELED_CSV_PATH}."
    )
    return {"merged": merged_count, "warnings": warnings}


@router.post("/api/auto-label/discard")
def discard_staged_rows():
    """Clear the staged file without merging, and resolve every pending
    run. The rows are not backed up anywhere by this endpoint; discard
    means discard."""
    header, staged_rows, _ = _read_rows(config.AUTO_LABELED_CSV_PATH)
    if header is None or not staged_rows:
        raise HTTPException(status_code=400, detail="Nothing staged to discard.")

    discarded_count = len(staged_rows)
    _rewrite_csv(config.AUTO_LABELED_CSV_PATH, BASE_CSV_HEADER, [])
    training_ledger.take_operator_rows()
    _resolve_all_runs()

    logging.warning(
        f"[+] Dashboard discard: {discarded_count} staged row(s) cleared "
        f"from {config.AUTO_LABELED_CSV_PATH} without merging."
    )
    return {"discarded": discarded_count}


TRIM_PREVIEW_SESSION_LIMIT = 50


def _load_training_rows_for_trim():
    if not config.TRAINING_CSV_PATH:
        raise HTTPException(
            status_code=400,
            detail="TRAINING_CSV_PATH is not configured. Set it (the same "
                   "--training-csv value install.sh/update.sh take for the "
                   "retrain timer) before trimming from the dashboard.",
        )
    header, rows = _read_training_csv(config.TRAINING_CSV_PATH)
    if header is None or not rows:
        raise HTTPException(status_code=400, detail="Training CSV is empty or missing, nothing to trim.")
    return header, rows


@router.get("/api/auto-label/trim-preview")
def trim_ddos_preview():
    """What a trim would drop, without changing the training CSV."""
    _, rows = _load_training_rows_for_trim()
    plan, _tagged = plan_ddos_trim(rows)
    return {
        "cap": plan["cap"],
        "ddos_rows": plan["ddos_rows"],
        "kept_ddos_rows": plan.get("kept_ddos_rows", plan["ddos_rows"]),
        "dropped_sessions": len(plan["sessions"]),
        "dropped_rows": plan["ddos_rows"] - plan.get("kept_ddos_rows", plan["ddos_rows"]),
        "sessions": plan["sessions"][:TRIM_PREVIEW_SESSION_LIMIT],
    }


@router.post("/api/auto-label/trim-ddos")
def trim_ddos_class(confirm: bool = False):
    """Caps config.TRAINING_CSV_PATH's DDoS (label 2) row count at the
    smaller of its Normal and Flash Crowd row counts, dropping whole
    DDoS sessions, the most redundant first (see training_balance.py).
    A deliberate, operator-clicked action, the same as Merge itself, never
    run automatically as part of a merge. It writes nothing unless confirm is
    true, and copies the file to a dated backup beside it first."""
    header, rows = _load_training_rows_for_trim()

    trimmed, dropped, cap = trim_ddos_sessions(rows)
    if dropped == 0:
        return {"dropped": 0, "cap": cap, "message": "DDoS is already at or under the cap, nothing trimmed."}
    if not confirm:
        raise HTTPException(
            status_code=409,
            detail=f"This would drop {dropped} DDoS row(s). Review GET /api/auto-label/trim-preview, "
                   "then repeat the request with confirm=true.",
        )

    backup = f"{config.TRAINING_CSV_PATH}.pre-trim-{time.strftime('%Y%m%d-%H%M%S')}.bak"
    _atomic_write(backup, lambda f: _write_csv(f, header, rows))
    _rewrite_csv(config.TRAINING_CSV_PATH, header, trimmed)
    logging.warning(
        f"[+] Dashboard trim: {dropped} DDoS row(s) dropped as whole sessions from "
        f"{config.TRAINING_CSV_PATH}, capped at {cap} (the smaller of Normal/Flash Crowd). "
        f"Backup at {backup}."
    )
    return {"dropped": dropped, "cap": cap, "remaining_rows": len(trimmed), "backup": backup}


STAGE_RANGE_ROW_LIMIT = 5000
VALID_LABELS = ("0", "1", "2")


def collect_range_rows(paths, start, end, limit=STAGE_RANGE_ROW_LIMIT):
    """Rows from the capture files whose timestamp lies in [start, end],
    cut to the 13 base columns. Rows are returned oldest first, at most
    limit of them, without repeats."""
    found = {}
    for path in paths:
        header, rows, _ = _read_rows(path)
        if header is None:
            continue
        for row in rows:
            by_name = dict(zip(header, row))
            try:
                ts = float(by_name["timestamp"])
                base = [by_name[name] for name in BASE_CSV_HEADER]
            except (KeyError, ValueError):
                continue
            if start <= ts <= end:
                found.setdefault((base[11], base[0], base[1]), base)
    ordered = sorted(found.values(), key=lambda r: float(r[11]))
    return ordered[:limit]


@router.post("/api/auto-label/stage-range")
def stage_range(body: dict):
    """Stages captured rows from a time range under an operator supplied
    label, for review and merge like any other staged row. This is the path
    from log analysis into training: an operator finds a pattern in the logs,
    decides what it was, and submits the range with that label."""
    try:
        start = float(body.get("start"))
        end = float(body.get("end"))
    except (TypeError, ValueError):
        raise HTTPException(status_code=400, detail="start and end must be Unix timestamps.")
    label = str(body.get("label", ""))
    if label not in VALID_LABELS:
        raise HTTPException(status_code=400, detail="label must be 0, 1 or 2.")
    if end < start:
        raise HTTPException(status_code=400, detail="end is before start.")

    rows = collect_range_rows(
        [config.PRETRAINING_CSV_PATH, config.ANOMALOUS_CSV_PATH, config.DDOS_CAPTURE_CSV_PATH],
        start, end,
    )
    if not rows:
        raise HTTPException(status_code=404, detail="No captured rows in that range.")
    labelled = [r[:-1] + [label] for r in rows]

    header, staged_rows, _ = _read_rows(config.AUTO_LABELED_CSV_PATH)
    existing = {(r[11], r[0], r[1]) for r in staged_rows if len(r) > 11}
    new_rows = [r for r in labelled if (r[11], r[0], r[1]) not in existing]
    if not new_rows:
        raise HTTPException(status_code=409, detail="Those rows are already staged.")
    _rewrite_csv(config.AUTO_LABELED_CSV_PATH, BASE_CSV_HEADER, staged_rows + new_rows)
    training_ledger.note_operator_rows(len(new_rows))
    logging.warning(
        f"[+] Staged {len(new_rows)} operator labelled row(s) (label {label}) "
        f"from {start} to {end}.")
    return {"staged": len(new_rows)}


def _write_csv(f, header, rows):
    w = csv.writer(f)
    w.writerow(header)
    w.writerows(rows)


def _resolve_all_runs():
    conn = db.connect()
    try:
        conn.execute("UPDATE auto_label_runs SET resolved = 1 WHERE resolved = 0")
        conn.commit()
    finally:
        conn.close()
