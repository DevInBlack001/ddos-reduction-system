"""
training_balance.py: caps the DDoS (label 2) row count in the training CSV
at the smaller of the Normal (label 0) and Flash Crowd (label 1) row
counts.

Same reasoning and the same session-aware trimming as
scripts/trim_ddos_class.py (kept as a separate, stdlib-only
implementation there deliberately, matching this project's own
scripts/ vs stage2/ boundary: scripts/ tools run standalone on a host
that may not have Stage 2's venv, stage2/ modules run inside it). This
module exists specifically so the dashboard's Auto Label page can
offer the same trim as a deliberate button click, not just a terminal
command, without duplicating call sites for csv reading that already
exist in auto_label.py.

The confidence gated auto-label pipeline (docs/training.md#confidence-gated-automatic-labeling)
captures DDoS unconditionally into ddos_capture.csv, but only captures
Normal/Flash Crowd candidates when the Isolation Forest also flags
them anomalous, a narrow, comparatively rare condition. A merge from
that queue is DDoS-heavy by construction, and left unchecked across
enough merges the training set's own class balance drifts further
DDoS-heavy each time.

Whole DDoS *sessions* are dropped, never individual rows picked out of
a session. train.py derives a session from timestamp gaps over 30
seconds or a label change; deleting scattered rows from the middle of
one real capture run opens a fake >30s gap where none existed,
fragmenting one session into two and corrupting the row count LOSO
depends on. Session detection here mirrors train.py's own exactly, on
the same 13 column, index based rows _read_rows() already returns
elsewhere in this file's callers.

Sessions that look most like another DDoS session are dropped first, so an
unusual attack shape is the last to go, and a trim never empties the class.
"""

import math

from auto_label import BASE_CSV_HEADER, TIMESTAMP_COL

LABEL_COL = BASE_CSV_HEADER.index("label")
NORMAL, FLASH_CROWD, DDOS = "0", "1", "2"
SESSION_GAP_SECONDS = 30.0
FEATURE_COLS = [i for i, name in enumerate(BASE_CSV_HEADER) if name not in ("timestamp", "label")]


def _assign_sessions(rows):
    """Returns a new list of (row, session_id) pairs, rows sorted by
    timestamp, mirroring train.py's own session detection exactly."""
    rows = sorted(rows, key=lambda r: float(r[TIMESTAMP_COL]))
    session_id = 0
    prev_ts = None
    prev_label = None
    tagged = []
    for row in rows:
        ts = float(row[TIMESTAMP_COL])
        label = row[LABEL_COL]
        is_new = prev_ts is None or (ts - prev_ts) > SESSION_GAP_SECONDS or label != prev_label
        if is_new:
            session_id += 1
        tagged.append((row, session_id))
        prev_ts = ts
        prev_label = label
    return tagged


def _session_centroids(ddos_sessions):
    """Mean of each session's standardised feature rows, one vector per
    session. Standardising over all DDoS rows keeps a feature with a large
    range (the rate) from deciding every distance."""
    all_rows = [r for rows in ddos_sessions.values() for r in rows]
    means, scales = [], []
    for col in FEATURE_COLS:
        values = [float(r[col]) for r in all_rows]
        mean = sum(values) / len(values)
        var = sum((v - mean) ** 2 for v in values) / len(values)
        means.append(mean)
        scales.append(math.sqrt(var) or 1.0)
    centroids = {}
    for sid, rows in ddos_sessions.items():
        centroids[sid] = [
            sum((float(r[col]) - means[k]) / scales[k] for r in rows) / len(rows)
            for k, col in enumerate(FEATURE_COLS)
        ]
    return centroids


def _distance(a, b):
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def plan_ddos_trim(rows):
    """Decide which DDoS sessions a trim would drop, without changing anything.

    Returns (plan, tagged_rows). The plan holds the cap (the smaller of the
    Normal and Flash Crowd row counts), the DDoS row count, and for each
    dropped session its first timestamp, row count and distance to its nearest
    kept neighbour. tagged_rows is None when nothing needs dropping.

    Sessions are dropped whole, most redundant first: the session whose
    feature centroid lies closest to another DDoS session goes before one that
    is unlike every other, so rare attack shapes survive. Dropping stops at
    the cap, and the last remaining session is never dropped, so a trim cannot
    empty the class (the result may then stay above the cap)."""
    counts = {NORMAL: 0, FLASH_CROWD: 0, DDOS: 0}
    for row in rows:
        counts[row[LABEL_COL]] = counts.get(row[LABEL_COL], 0) + 1
    cap = min(counts.get(NORMAL, 0), counts.get(FLASH_CROWD, 0))
    plan = {"cap": cap, "ddos_rows": counts[DDOS], "dropped_session_ids": [], "sessions": []}
    if counts[DDOS] <= cap:
        return plan, None

    tagged = _assign_sessions(rows)
    ddos_sessions = {}
    for row, sid in tagged:
        if row[LABEL_COL] == DDOS:
            ddos_sessions.setdefault(sid, []).append(row)
    centroids = _session_centroids(ddos_sessions)

    kept = set(ddos_sessions)
    kept_rows = counts[DDOS]
    while kept_rows > cap and len(kept) > 1:
        best = None
        for sid in kept:
            nearest = min(_distance(centroids[sid], centroids[o]) for o in kept if o != sid)
            first_ts = float(ddos_sessions[sid][0][TIMESTAMP_COL])
            key = (nearest, first_ts)
            if best is None or key < best[0]:
                best = (key, sid)
        (nearest, first_ts), sid = best
        kept.discard(sid)
        kept_rows -= len(ddos_sessions[sid])
        plan["dropped_session_ids"].append(sid)
        plan["sessions"].append({"start": first_ts, "rows": len(ddos_sessions[sid]), "nearest": round(nearest, 3)})
    plan["kept_ddos_rows"] = kept_rows
    return plan, tagged


def trim_ddos_sessions(rows):
    """rows: a list of BASE_CSV_HEADER-shaped rows (lists), the same shape
    _read_rows() returns. Returns (kept_rows, dropped_count, cap) after
    dropping the DDoS sessions plan_ddos_trim chooses."""
    plan, tagged = plan_ddos_trim(rows)
    if not plan["dropped_session_ids"]:
        return rows, 0, plan["cap"]
    dropped_ids = set(plan["dropped_session_ids"])
    result = [row for row, sid in tagged if not (row[LABEL_COL] == DDOS and sid in dropped_ids)]
    return result, plan["ddos_rows"] - plan["kept_ddos_rows"], plan["cap"]
