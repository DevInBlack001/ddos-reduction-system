#!/usr/bin/env python3
"""Compare the verdicts of a replayed phase with the recorded run.

Usage:
  replay_compare.py RESULTS_JSON MODE PHASE VERDICTS BLOCKS
  replay_compare.py --windows RECORDED_STAGE2_LOG MANIFEST PHASE REPLAY_EPOCHS REPLAY_START

RESULTS_JSON is the results.json of the recorded session, MODE the capture mode
(kernel or pcap) of the recording, PHASE the phase name, VERDICTS the number of
DDoS verdict lines Stage 2 logged during the replay and BLOCKS the number of
blocks. Prints one line and exits 0 on PASS, 1 on FAIL, 2 when the phase is
missing from the recording.

The replay passes when the verdict count is within TOLERANCE (default 0.35) of
the recorded count, with a floor of 5 verdicts, a block happened wherever the
recorded run blocked and no block happened where it did not. The tolerance is a
starting point: the sensor learns its own baseline during a replay, so the
counts do not repeat exactly.

The --windows form compares when the verdicts fell. Both runs are cut into
windows of REPLAY_WINDOW_S seconds (default 10) counted from the start of the
phase (the recorded run) and from REPLAY_START (the replay, an epoch in seconds).
A window is flagged when it holds a verdict. A flagged window matches when the
other run has one in the same window or a neighbouring one, which absorbs the
second or two of start up difference. It passes when at least REPLAY_WINDOW_MATCH
(default 0.7) of the replay's flagged windows match a recorded one and of the
recorded flagged windows match a replayed one. When one run has no flagged window,
the other may have at most REPLAY_WINDOW_FLOOR (default 1). REPLAY_EPOCHS is a file
with one verdict epoch per line.
"""
import datetime
import json
import os
import sys

TOLERANCE = float(os.environ.get("REPLAY_TOLERANCE", "0.35"))
FLOOR = int(os.environ.get("REPLAY_FLOOR", "5"))
WINDOW_S = float(os.environ.get("REPLAY_WINDOW_S", "10"))
WINDOW_MATCH = float(os.environ.get("REPLAY_WINDOW_MATCH", "0.7"))
WINDOW_FLOOR = int(os.environ.get("REPLAY_WINDOW_FLOOR", "1"))
VERDICT_MARKS = ("Class-2 window", "Class-2 verdict but no active flow data")


def recorded_phase(results, mode, phase):
    runs = results["runs"] if isinstance(results, dict) and "runs" in results else results
    for run in runs:
        if str(run.get("mode") or "pcap") == mode and phase in run.get("phases", {}):
            return run["phases"][phase]
    return None


def judge(recorded, verdicts, blocks, tolerance=TOLERANCE, floor=FLOOR):
    """Return (passed, text) for one replayed phase."""
    want = int(recorded.get("class2_verdicts") or 0)
    want_blocks = int(recorded.get("blocks") or 0)
    allowed = max(floor, tolerance * want)
    problems = []
    if abs(verdicts - want) > allowed:
        problems.append(f"verdicts {verdicts} against {want} recorded (allowed difference {allowed:.0f})")
    if want_blocks > 0 and blocks == 0:
        problems.append(f"no block, the recording had {want_blocks}")
    if want_blocks == 0 and blocks > 0:
        problems.append(f"{blocks} unexpected blocks, the recording had none")
    text = f"verdicts {verdicts} (recorded {want}), blocks {blocks} (recorded {want_blocks})"
    return (not problems), text if not problems else "; ".join(problems)


def manifest_span(manifest_text, phase):
    """(start, end) epochs of a phase in a phase_manifest.tsv, or None."""
    for line in manifest_text.splitlines()[1:]:
        cols = line.split("\t")
        if len(cols) >= 3 and cols[0] == phase:
            return float(cols[1]), float(cols[2])
    return None


def log_verdict_epochs(log_text, year):
    """Epochs (UTC) of the verdict lines in a journal text such as 'Dec 31 10:27:32.655399 host ...'."""
    out = []
    for line in log_text.splitlines():
        if not any(m in line for m in VERDICT_MARKS):
            continue
        try:
            stamp = datetime.datetime.strptime(f"{year} {line[:22]}", "%Y %b %d %H:%M:%S.%f")
        except ValueError:
            continue
        out.append(stamp.replace(tzinfo=datetime.timezone.utc).timestamp())
    return out


def flagged_windows(epochs, start, length, window_s=WINDOW_S):
    """Indexes of the windows, counted from start, that hold a verdict."""
    return {int((t - start) // window_s) for t in epochs if start <= t < start + length}


def judge_windows(recorded, replayed, match=WINDOW_MATCH, floor=WINDOW_FLOOR):
    """Return (passed, text) comparing two sets of flagged window indexes."""
    def near(i, other):
        return any(j in other for j in (i - 1, i, i + 1))
    text = f"flagged windows {len(replayed)} (recorded {len(recorded)})"
    if not recorded or not replayed:
        extra = max(len(recorded), len(replayed))
        return extra <= floor, text
    precision = sum(near(i, recorded) for i in replayed) / len(replayed)
    recall = sum(near(i, replayed) for i in recorded) / len(recorded)
    text += f", {precision:.0%} of the replay's match, {recall:.0%} of the recording's"
    return (precision >= match and recall >= match), text


def windows_main(argv):
    if len(argv) != 7:
        print(__doc__, file=sys.stderr)
        return 2
    _, _, log_path, manifest_path, phase, epochs_path, replay_start = argv
    with open(manifest_path) as f:
        span = manifest_span(f.read(), phase)
    if span is None:
        print(f"{phase}: not in the manifest")
        return 2
    start, end = span
    year = datetime.datetime.fromtimestamp(start, datetime.timezone.utc).year
    with open(log_path, errors="replace") as f:
        recorded = flagged_windows(log_verdict_epochs(f.read(), year), start, end - start)
    with open(epochs_path) as f:
        epochs = [float(x) for x in f.read().split()]
    replayed = flagged_windows(epochs, float(replay_start), end - start)
    passed, text = judge_windows(recorded, replayed)
    print(f"{'PASS' if passed else 'FAIL'}  {phase} by time window: {text}")
    return 0 if passed else 1


def main(argv):
    if len(argv) > 1 and argv[1] == "--windows":
        return windows_main(argv)
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    _, path, mode, phase, verdicts, blocks = argv
    with open(path) as f:
        results = json.load(f)
    recorded = recorded_phase(results, mode, phase)
    if recorded is None:
        print(f"{phase}: not in the recorded {mode} run")
        return 2
    passed, text = judge(recorded, int(verdicts), int(blocks))
    print(f"{'PASS' if passed else 'FAIL'}  {phase}: {text}")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
