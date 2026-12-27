#!/usr/bin/env python3
"""
trim_ddos_class.py: caps the DDoS (label 2) row count in a training CSV
at the smaller of the Normal (label 0) and Flash Crowd (label 1) row
counts, so DDoS can never outnumber either other class.

Why this exists: the confidence gated auto-label pipeline
(docs/training.md#confidence-gated-automatic-labeling) captures DDoS
unconditionally into ddos_capture.csv, but only captures Normal and
Flash Crowd candidates when the Isolation Forest also flags them
anomalous, a narrow, comparatively rare condition. A merge from that
queue is DDoS-heavy by construction, not by any fault in the data
itself, and left unchecked across enough merges the training set's
own class balance drifts further DDoS-heavy each time.

Run this once, right after every merge into the training CSV (the
dashboard's Merge button, or a manual append), before the next
retrain. It is not run automatically as part of the merge itself,
deliberately: this project's own convention is that training data
changes are deliberate, operator-run steps, never a hidden side
effect (see docs/training.md's own reasoning for why an Anomalous
flag does not retrain anything by itself).

Whole DDoS *sessions* are dropped, never individual rows picked at
random out of a session. train.py derives a session from timestamp
gaps over 30 seconds or a label change, computed on the raw sorted
rows; deleting scattered rows from the middle of one real capture run
opens up a fake >30s gap where none existed, splitting one session
into two and corrupting the row count LOSO evaluation depends on
(train.py's own comment on this exact failure mode is what this
script's session detection is copied from, kept in sync deliberately
rather than imported, since train.py's own detection runs on a
pandas DataFrame this script has no reason to depend on).

The sessions that look most like another DDoS session are dropped
first, so an unusual attack shape is the last to go, and the last
remaining session is never dropped, so the class cannot be emptied
(the result may then stay above the cap). The same rule is in
stage2/training_balance.py, which the dashboard uses.

Usage:
    trim_ddos_class.py <path/to/training.csv> [--dry-run]

Writes the trimmed result back to the same file (in place) unless
--dry-run is given, in which case nothing is written and only the
before/after counts are reported. A dated backup of the original is
written beside the file before an in place change.
"""

import argparse
import csv
import math
import shutil
import sys
import time

LABEL_COL = "label"
TIMESTAMP_COL = "timestamp"
NORMAL, FLASH_CROWD, DDOS = "0", "1", "2"
SESSION_GAP_SECONDS = 30.0
NON_FEATURE_COLS = (LABEL_COL, TIMESTAMP_COL, "_session_id")


def assign_sessions(rows):
    """Mirrors train.py's own session detection exactly: sorted by
    timestamp, a new session starts whenever the gap since the previous
    row exceeds SESSION_GAP_SECONDS or the label changes. Returns rows
    in that sorted order, each annotated with its session_id."""
    rows = sorted(rows, key=lambda r: float(r[TIMESTAMP_COL]))
    session_id = 0
    prev_ts = None
    prev_label = None
    for row in rows:
        ts = float(row[TIMESTAMP_COL])
        label = row[LABEL_COL]
        is_new = prev_ts is None or (ts - prev_ts) > SESSION_GAP_SECONDS or label != prev_label
        if is_new:
            session_id += 1
        row["_session_id"] = session_id
        prev_ts = ts
        prev_label = label
    return rows


def session_centroids(ddos_sessions, feature_cols):
    """Mean of each session's standardised feature rows."""
    all_rows = [r for rows in ddos_sessions.values() for r in rows]
    means, scales = [], []
    for col in feature_cols:
        values = [float(r[col]) for r in all_rows]
        mean = sum(values) / len(values)
        var = sum((v - mean) ** 2 for v in values) / len(values)
        means.append(mean)
        scales.append(math.sqrt(var) or 1.0)
    return {
        sid: [
            sum((float(r[col]) - means[k]) / scales[k] for r in rows) / len(rows)
            for k, col in enumerate(feature_cols)
        ]
        for sid, rows in ddos_sessions.items()
    }


def trim_ddos_sessions(rows):
    """Returns (kept_rows, dropped_row_count, cap). Drops whole DDoS
    sessions, the most redundant first (closest to another DDoS session),
    until the retained DDoS row count is at or under the cap (the smaller
    of the Normal and Flash Crowd row counts) or one session is left.
    Every Normal and Flash Crowd row, and every row of a DDoS session not
    dropped, is returned unchanged and in its original sorted order."""
    rows = assign_sessions(rows)

    counts = {NORMAL: 0, FLASH_CROWD: 0, DDOS: 0}
    for row in rows:
        counts[row[LABEL_COL]] = counts.get(row[LABEL_COL], 0) + 1
    cap = min(counts.get(NORMAL, 0), counts.get(FLASH_CROWD, 0))

    if counts.get(DDOS, 0) <= cap:
        return rows, 0, cap

    ddos_sessions = {}
    for row in rows:
        if row[LABEL_COL] == DDOS:
            ddos_sessions.setdefault(row["_session_id"], []).append(row)

    feature_cols = [c for c in rows[0].keys() if c not in NON_FEATURE_COLS]
    centroids = session_centroids(ddos_sessions, feature_cols)

    kept_ddos_session_ids = set(ddos_sessions)
    kept_ddos_row_count = counts[DDOS]
    while kept_ddos_row_count > cap and len(kept_ddos_session_ids) > 1:
        best = None
        for sid in kept_ddos_session_ids:
            nearest = min(
                math.dist(centroids[sid], centroids[o])
                for o in kept_ddos_session_ids if o != sid
            )
            key = (nearest, float(ddos_sessions[sid][0][TIMESTAMP_COL]))
            if best is None or key < best[0]:
                best = (key, sid)
        sid = best[1]
        kept_ddos_session_ids.discard(sid)
        kept_ddos_row_count -= len(ddos_sessions[sid])

    dropped = counts[DDOS] - kept_ddos_row_count
    result = [
        row for row in rows
        if row[LABEL_COL] != DDOS or row["_session_id"] in kept_ddos_session_ids
    ]
    return result, dropped, cap


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("csv_path", help="Training CSV to trim in place.")
    parser.add_argument(
        "--dry-run", action="store_true",
        help="Report the before/after counts without writing the file.",
    )
    args = parser.parse_args()

    with open(args.csv_path, newline="") as f:
        reader = csv.DictReader(f)
        fieldnames = reader.fieldnames
        rows = list(reader)

    if not fieldnames or LABEL_COL not in fieldnames or TIMESTAMP_COL not in fieldnames:
        print(f"[-] {args.csv_path} has no '{LABEL_COL}'/'{TIMESTAMP_COL}' columns, refusing to touch it.", file=sys.stderr)
        sys.exit(1)

    before = {NORMAL: 0, FLASH_CROWD: 0, DDOS: 0}
    for row in rows:
        before[row.get(LABEL_COL, "")] = before.get(row.get(LABEL_COL, ""), 0) + 1
    print(f"[+] Before: Normal={before.get(NORMAL, 0)} Flash Crowd={before.get(FLASH_CROWD, 0)} DDoS={before.get(DDOS, 0)}")

    trimmed, dropped, cap = trim_ddos_sessions(rows)

    if dropped == 0:
        print(f"[+] DDoS ({before.get(DDOS, 0)}) already at or under the cap ({cap}), nothing to trim.")
        return

    after = {NORMAL: 0, FLASH_CROWD: 0, DDOS: 0}
    for row in trimmed:
        after[row.get(LABEL_COL, "")] = after.get(row.get(LABEL_COL, ""), 0) + 1
    print(f"[+] DDoS cap is {cap} (the smaller of Normal/Flash Crowd). Dropping {dropped} DDoS row(s) as whole sessions, the most redundant first.")
    print(f"[+] After: Normal={after.get(NORMAL, 0)} Flash Crowd={after.get(FLASH_CROWD, 0)} DDoS={after.get(DDOS, 0)}")

    if args.dry_run:
        print("[+] --dry-run: not writing changes.")
        return

    backup = f"{args.csv_path}.pre-trim-{time.strftime('%Y%m%d-%H%M%S')}.bak"
    shutil.copyfile(args.csv_path, backup)
    print(f"[+] Backed up the original to {backup}.")
    with open(args.csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in trimmed:
            writer.writerow({k: row[k] for k in fieldnames})
    print(f"[+] Wrote trimmed CSV back to {args.csv_path}.")


if __name__ == "__main__":
    main()
