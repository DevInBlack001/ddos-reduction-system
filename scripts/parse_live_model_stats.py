#!/usr/bin/env python3
"""Per phase live model figures from a benchmark session report.

    python3 scripts/parse_live_model_stats.py benchmark-live-results/<session>/report.txt out.json

For each backend run and phase it records the windows scored, the DDoS
verdicts, Isolation Forest flags, enforcement counts and time to first verdict
and block. A phase is an attack phase when its traffic includes the attacker.
Window level rates treat every window of an attack phase as an attack window
and every window of any other phase as benign, so they are indicative figures.
The window count of an attack phase is the larger of the windows Stage 2 scored
and the windows Stage 1 flagged, because Stage 2 scores fewer windows when it
falls behind the sensor.
"""
import json
import re
import sys

ATTACK_WORDS = ("attacker", "all_three")


def parse(text):
    runs, cur_run, cur = {}, None, None
    for line in text.splitlines():
        m = re.match(r"=== Run report: (\w+) backend", line)
        if m:
            cur_run = "kernel" if m.group(1) == "kernel" else "pcap"
            runs.setdefault(cur_run, {})
            cur = None
            continue
        if line.startswith("=== ") and "Run report" not in line:
            cur_run, cur = None, None
        if cur_run is None:
            continue
        m = re.match(r"--- Phase: (\S+) ", line)
        if m:
            cur = runs[cur_run].setdefault(m.group(1), {})
            continue
        if cur is None:
            continue
        for key, pat in (
            ("verdicts", r"Class-2 \(DDoS\) verdicts \(Stage 2\): (\d+)"),
            ("flagged", r"Anomaly-flagged windows \(Stage 1\): (\d+)"),
        ):
            m = re.search(pat, line)
            if m:
                cur[key] = int(m.group(1))
        m = re.search(r"Isolation Forest flags \(Anomalous\): (\d+) of (\d+) windows", line)
        if m:
            cur["if_flags"], cur["windows"] = int(m.group(1)), int(m.group(2))
        m = re.search(r"Enforcement actions triggered: \d+ \((\d+) blocks, (\d+) rate limits\)", line)
        if m:
            cur["blocks"], cur["rate_limits"] = int(m.group(1)), int(m.group(2))
        m = re.search(r"first DDoS verdict ([\d.]+)s, first block ([\d.]+)s", line)
        if m:
            cur["first_verdict_s"], cur["first_block_s"] = float(m.group(1)), float(m.group(2))
        else:
            m = re.search(r"first DDoS verdict ([\d.]+)s", line)
            if m:
                cur["first_verdict_s"] = float(m.group(1))
    for phases in runs.values():
        for name, p in phases.items():
            p["attack"] = any(w in name for w in ATTACK_WORDS)
    return runs


def summary(phases):
    tp = fp = fn = tn = 0
    for p in phases.values():
        w = max(p.get("windows", 0), p.get("flagged", 0)) if p["attack"] else p.get("windows", 0)
        v = min(p.get("verdicts", 0), w)
        if p["attack"]:
            tp += v
            fn += w - v
        else:
            fp += v
            tn += w - v
    total = tp + fp + fn + tn
    return {
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "false_negative_rate": fn / (tp + fn) if tp + fn else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "accuracy": (tp + tn) / total if total else None,
        "windows": total,
    }


def main():
    runs = parse(open(sys.argv[1]).read())
    out = {"runs": runs, "summary": {k: summary(v) for k, v in runs.items()}}
    json.dump(out, open(sys.argv[2], "w"), indent=1)
    for k, s in out["summary"].items():
        print(k, {a: (round(b, 4) if isinstance(b, float) else b) for a, b in s.items()})


if __name__ == "__main__":
    main()
