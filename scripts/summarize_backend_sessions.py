#!/usr/bin/env python3
"""Mean, spread and every session of the window level figures for each backend.

    python3 scripts/summarize_backend_sessions.py report1.txt report2.txt report3.txt

Each report is the report.txt of one benchmark session that ran both backends.
The figures come from parse_live_model_stats.py. The output lists every session,
then the mean and the sample standard deviation per backend, and the paired
difference (kernel minus libpcap) per session. One session is not an estimate of
spread, so with fewer than two sessions the spread is reported as not available.
"""
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import parse_live_model_stats as stats  # noqa: E402

METRICS = ("recall", "false_positive_rate", "precision", "accuracy")
BACKENDS = ("kernel", "pcap")
MAX_REPORT_BYTES = 64 * 1024 * 1024


def read_report(path):
    with open(path, "r", errors="replace") as f:
        return f.read(MAX_REPORT_BYTES)


def session_figures(text):
    runs = stats.parse(text)
    return {backend: stats.summary(phases) for backend, phases in runs.items()}


def mean(values):
    return sum(values) / len(values) if values else None


def sample_sd(values):
    if len(values) < 2:
        return None
    m = mean(values)
    return math.sqrt(sum((v - m) ** 2 for v in values) / (len(values) - 1))


def aggregate(sessions):
    """sessions: list of {backend: {metric: value}}. Returns per backend and paired figures."""
    out = {"backends": {}, "paired": {}}
    for backend in BACKENDS:
        out["backends"][backend] = {}
        for metric in METRICS:
            values = [s[backend][metric] for s in sessions
                      if backend in s and s[backend].get(metric) is not None]
            out["backends"][backend][metric] = {"values": values, "mean": mean(values), "sd": sample_sd(values)}
    for metric in METRICS:
        diffs = [s["kernel"][metric] - s["pcap"][metric] for s in sessions
                 if "kernel" in s and "pcap" in s
                 and s["kernel"].get(metric) is not None and s["pcap"].get(metric) is not None]
        out["paired"][metric] = {"values": diffs, "mean": mean(diffs), "sd": sample_sd(diffs)}
    return out


def fmt(value):
    return "n/a" if value is None else f"{value * 100:.1f}%"


def render(sessions, agg):
    lines = ["Sessions (window level, indicative figures):"]
    for i, s in enumerate(sessions, 1):
        for backend in BACKENDS:
            if backend in s:
                m = s[backend]
                lines.append(f"  session {i} {backend}: recall {fmt(m['recall'])}, false positive rate "
                             f"{fmt(m['false_positive_rate'])}, precision {fmt(m['precision'])}, "
                             f"accuracy {fmt(m['accuracy'])}, {m['windows']} windows")
    lines.append(f"Across {len(sessions)} sessions (mean, sample standard deviation):")
    for backend in BACKENDS:
        parts = [f"{metric} {fmt(agg['backends'][backend][metric]['mean'])} "
                 f"(sd {fmt(agg['backends'][backend][metric]['sd'])})" for metric in METRICS]
        lines.append(f"  {backend}: " + ", ".join(parts))
    lines.append("Paired difference, kernel minus libpcap, per session (mean, sd):")
    for metric in METRICS:
        p = agg["paired"][metric]
        lines.append(f"  {metric}: {fmt(p['mean'])} (sd {fmt(p['sd'])})")
    return "\n".join(lines)


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    sessions = [session_figures(read_report(p)) for p in argv[1:]]
    print(render(sessions, aggregate(sessions)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
