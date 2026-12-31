#!/usr/bin/env python3
"""Compare the verdicts of a replayed phase with the recorded run.

Usage:
  replay_compare.py RESULTS_JSON MODE PHASE VERDICTS BLOCKS

RESULTS_JSON is the results.json of the recorded session, MODE the capture mode
(kernel or pcap) of the recording, PHASE the phase name, VERDICTS the number of
DDoS verdict lines Stage 2 logged during the replay and BLOCKS the number of
blocks. Prints one line and exits 0 on PASS, 1 on FAIL, 2 when the phase is
missing from the recording.

The replay passes when the verdict count is within TOLERANCE (default 0.35) of
the recorded count, with a floor of 5 verdicts, a block happened wherever the
recorded run blocked and no block happened where it did not. Only counts are
compared, not when the verdicts fell. The tolerance is a starting point: the
sensor learns its own baseline during a replay, so the counts do not repeat
exactly.
"""
import json
import os
import sys

TOLERANCE = float(os.environ.get("REPLAY_TOLERANCE", "0.35"))
FLOOR = int(os.environ.get("REPLAY_FLOOR", "5"))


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


def main(argv):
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
