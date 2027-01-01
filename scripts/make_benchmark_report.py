#!/usr/bin/env python3
"""
make_benchmark_report.py: writes benchmark_report.pdf for a finished benchmark.

What it does
  Reads the files a benchmark leaves behind and renders a portrait A4 PDF in the
  look of the FLOD incident report, on a light theme: a plain summary, the
  backends and settings, pass or fail checks, result tables, diagrams with short
  captions, and (for repeated sessions) the spread across sessions. A section
  whose data is missing shows a "not recorded in this run" note and the rest of
  the report still renders.

How it works
  The directory can be any of these:
    a session directory written by scripts/benchmark_live.sh (session_<UTC time>,
      with results.json, report.txt, kernel_run1, pcap_run1 and so on);
    a comparison directory written by scripts/benchmark_repeat_sessions.sh
      (compare_<UTC time>, with setup.txt, summary.txt and s1, s2, ...);
    the output folder that holds them (benchmark-live-results), in which case the
      newest session or comparison inside it is used.
  The window level figures come from results.json (or from report.txt when
  results.json is missing). Every file read is size capped, symlinks are refused,
  and nothing is executed or deserialised except JSON. The charts are drawn as
  inline SVG, so no JavaScript or image files are involved.

  The pass or fail limits are starting points, not proven values, and can be
  changed with the options below.

Backfill
  With --backfill the script finds every past benchmark and writes one PDF per
  benchmark (never one combined report). It searches the --source folders
  (default: benchmark-live-results, docs/data and runs in the repository):
  session and comparison folders, saved figures files (live_model_*.json,
  benchmark_*.json) and Lab Control runs of the benchmark playbooks. A session
  whose results.json was never written is analysed from its own logs. Anything
  else (lock files, logs, loose files, other playbook runs) is skipped and
  listed. The PDF goes beside the benchmark's data when that folder is inside
  the repository and ignored by git, otherwise into --out (default
  reports/benchmark-backfill, named YYYYMMDD-HHMMSS-<id>.pdf). An existing PDF
  is kept unless --force is given. A validation table (benchmark, date, input
  files, sections rendered and degraded, PDF size, result) is printed and saved
  as backfill_summary.md in --out. The exit code is 1 when any benchmark failed
  to render at all; a degraded report counts as rendered.

Usage
  python3 scripts/make_benchmark_report.py <run-directory> [--output FILE]
      [--date YYYY-MM-DD] [--min-recall PCT] [--max-false-alarm PCT]
      [--min-capture-share PCT] [--max-probe-loss PCT] [--max-first-block-secs SECS]
  python3 scripts/make_benchmark_report.py --backfill [--date YYYY-MM-DD]
      [--source DIR ...] [--out DIR] [--force]
  --date limits the report to one day: with --backfill only the benchmarks of that
  day get a PDF, and with a folder of benchmarks the newest one of that day is
  used. It is empty (all dates) by default. Lab Control asks for it.
  The PDF is written to <run-directory>/benchmark_report.pdf unless --output is
  given. Exit codes: 0 written, 1 other failure, 2 bad arguments or directory,
  3 WeasyPrint is not installed, 4 WeasyPrint is installed but its system
  libraries (Pango) are missing.

Environment
  None is read. The benchmark scripts call this with python3 and a failure never
  fails the benchmark; set BENCHMARK_REPORT_PYTHON to choose another interpreter
  (for example the Stage 2 virtual environment, which already has WeasyPrint).
  WeasyPrint is pinned in stage2/requirements.txt; install it with
  pip install weasyprint.
"""

import argparse
import html
import json
import math
import os
import re
import sys
import tempfile
from datetime import datetime, timezone

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(SCRIPT_DIR)
sys.path.insert(0, SCRIPT_DIR)

import make_benchmark_charts as charts  # noqa: E402
import parse_live_model_stats as stats  # noqa: E402
import summarize_backend_sessions as spread  # noqa: E402

OUTPUT_NAME = "benchmark_report.pdf"
MAX_JSON_BYTES = 32 * 1024 * 1024
MAX_TEXT_BYTES = 8 * 1024 * 1024
MAX_RUNS = 64
MAX_PHASES = 80
MAX_SESSIONS = 99
MAX_FIELD = 160
PATH_RE = re.compile(r"^[A-Za-z0-9_./@:+-]{1,4096}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,120}$")
STAMP_RE = re.compile(r"^(session|compare)_(\d{8}T\d{6}Z)$")
SECRETISH = re.compile(r"key|pass|secret|token|host|user|addr|ip", re.I)

PHASE_ORDER = ("normal", "flash_crowd", "attacker", "normal_flashcrowd",
               "normal_attacker", "flashcrowd_attacker", "all_three")
BACKEND_LABEL = {"kernel": "Kernel (XDP)", "pcap": "libpcap", "off": "Unprotected"}
PALETTE = {"kernel": "#3f7f98", "pcap": "#c98532", "off": "#7d838f"}
EXTRA_COLORS = ("#a78bfa", "#c8493c", "#b8a03a")
SETUP_KEYS = ("CAPTURE_MODES", "CALIBRATE", "CALIBRATE_FIXED_FLAGS", "RUNS_PER_MODE", "TTL_REPEATS",
              "COVERAGE_SECS", "ATTACK_SWEEP_SECS", "PATH_SHIFT_SECS", "NORMAL_SECS",
              "FLASHCROWD_SECS", "ATTACK_SECS", "PAIR_SECS", "WARMUP_TIMEOUT_SECS")
RUN_INFO_KEYS = ("warmed", "warmup_secs", "ingress_iface", "egress_iface", "firewall_backends", "attack_sources",
                 "normal_sources", "flashcrowd_sources", "calibrate", "attack_sweep_secs",
                 "coverage_secs", "ttl_repeats", "path_shift_secs", "limit_steps_pps")
NOT_RECORDED = "Not recorded in this run."

DEFAULT_LIMITS = {
    "min_recall": 90.0,
    "max_false_alarm": 5.0,
    "min_capture_share": 99.0,
    "max_probe_loss": 1.0,
    "max_nic_drop": 0.1,
    "max_first_block_secs": 60.0,
}


class ReportError(Exception):
    pass


# Bounded, symlink refusing readers

def read_capped(path, cap):
    """Bytes of a regular file, at most cap, or None when absent or not readable."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            return fh.read(cap)
    except OSError:
        return None


def read_text(path, cap=MAX_TEXT_BYTES):
    raw = read_capped(path, cap)
    return None if raw is None else raw.decode("utf-8", "replace")


def read_json(path, cap=MAX_JSON_BYTES):
    raw = read_capped(path, cap + 1)
    if raw is None or len(raw) > cap:
        return None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        return None


def real_subdirs(path, prefix=""):
    """Names of real (not symlinked) subdirectories, sorted."""
    try:
        names = sorted(os.listdir(path))
    except OSError:
        return []
    return [n for n in names if n.startswith(prefix)
            and os.path.isdir(os.path.join(path, n)) and not os.path.islink(os.path.join(path, n))]


def clip(value, size=MAX_FIELD):
    text = str(value)
    return text if len(text) <= size else text[:size] + "..."


def key_values(path):
    out = {}
    text = read_text(path, 256 * 1024)
    for line in (text or "").splitlines()[:500]:
        key, sep, value = line.partition("=")
        if sep and re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,60}$", key):
            out[key] = clip(value.strip().strip('"'))
    return out


# Number helpers

def num(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def dig(data, *keys):
    for key in keys:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def mean(values):
    vals = [v for v in map(num, values) if v is not None]
    return sum(vals) / len(vals) if vals else None


def fmt(value, spec=".1f", unit=""):
    v = num(value)
    return "n/a" if v is None else format(v, spec) + unit


def pct(value):
    v = num(value)
    return "n/a" if v is None else f"{v * 100:.1f}%"


# Loading

def find_target(root, date=None):
    """Resolve the directory to report on: a session, a comparison, or the newest of either in root.
    With date (YYYYMMDD) only benchmarks of that day are considered."""
    if os.path.exists(os.path.join(root, "results.json")) or os.path.exists(os.path.join(root, "setup.txt")):
        return root
    if any(os.path.exists(os.path.join(root, d, "phase_boundaries.tsv")) for d in real_subdirs(root)):
        return root
    stamped = [(STAMP_RE.match(d).group(2), d) for d in real_subdirs(root) if STAMP_RE.match(d)]
    if date:
        stamped = [s for s in stamped if s[0].startswith(date)]
        if not stamped:
            raise ReportError(f"no benchmark found on {date[:4]}-{date[4:6]}-{date[6:]} in {root}")
    if stamped:
        return os.path.join(root, max(stamped)[1])
    return root


def load_runs(session_dir, tag):
    """Per run result dicts from results.json, each tagged with the session label."""
    data = read_json(os.path.join(session_dir, "results.json"))
    runs = []
    if isinstance(data, list):
        for item in data[:MAX_RUNS]:
            if isinstance(item, dict) and isinstance(item.get("phases"), dict):
                item = dict(item)
                item["session"] = tag
                runs.append(item)
    return runs


def window_entries(runs, report_text):
    """{mode: {key: {attack, windows, verdicts, flagged}}} for the window level figures."""
    out = {}
    for r in runs:
        mode = str(r.get("mode") or "pcap")
        for name, p in (r.get("phases") or {}).items():
            if name.startswith("limit_") or not isinstance(p, dict) or num(p.get("windows_received")) is None:
                continue
            out.setdefault(mode, {})[f"{r.get('run', '1')}:{name}"] = {
                "attack": bool(p.get("is_attack")), "windows": int(p["windows_received"]),
                "verdicts": int(p.get("class2_verdicts") or 0), "flagged": int(p.get("anomaly_windows") or 0)}
    if not out and report_text:
        for mode, phases in stats.parse(report_text).items():
            out[mode] = {k: v for k, v in phases.items() if not k.startswith("limit_")}
    return out


def analyze_missing_results(path):
    """Run the analyzer's own functions on a session whose results.json was never written."""
    import contextlib
    import io
    try:
        import analyze_live_benchmark as analyzer
        runs = []
        with contextlib.redirect_stdout(io.StringIO()):
            for run_dir in analyzer.find_runs(path)[:MAX_RUNS]:
                try:
                    result = analyzer.analyze_run(run_dir)
                except (SystemExit, Exception):
                    continue
                runs.append(analyzer.json_safe(result))
        return runs
    except (SystemExit, Exception):
        return []


class Session:
    def __init__(self, path, tag, analyze_missing=False, runs=None):
        self.path = path
        self.tag = tag
        self.runs = runs if runs is not None else load_runs(path, tag)
        if runs is None and not self.runs and analyze_missing:
            self.runs = analyze_missing_results(path)
            for r in self.runs:
                r["session"] = tag
        self.report_text = read_text(os.path.join(path, "report.txt")) if path else None
        self.windows = window_entries(self.runs, self.report_text)

    def figures(self):
        return {m: stats.summary(p) for m, p in self.windows.items() if m in ("kernel", "pcap") and p}


def snapshot_runs(data):
    """Pseudo runs from a docs/data snapshot (live_model_*.json or benchmark_*.json), or None."""
    if not isinstance(data, dict):
        return None
    runs = []
    if isinstance(data.get("runs"), dict):
        for mode, phases in list(data["runs"].items())[:4]:
            if not isinstance(phases, dict):
                continue
            conv = {}
            for name, p in list(phases.items())[:MAX_PHASES]:
                if isinstance(p, dict):
                    conv[str(name)] = {"is_attack": bool(p.get("attack")), "windows_received": p.get("windows"),
                                       "anomaly_windows": p.get("flagged"), "class2_verdicts": p.get("verdicts"),
                                       "blocks": p.get("blocks"), "ratelimits": p.get("rate_limits"),
                                       "if_flags": p.get("if_flags"), "first_class2_secs": p.get("first_verdict_s"),
                                       "first_block_secs": p.get("first_block_s"), "is_fresh": "first_block_s" in p}
            runs.append({"mode": str(mode), "run": "1", "phases": conv})
    elif isinstance(data.get("phases"), dict):
        verdicts = data.get("verdicts") if isinstance(data.get("verdicts"), dict) else {}
        for mode, phases in list(data["phases"].items())[:4]:
            if not isinstance(phases, dict):
                continue
            conv = {}
            for name, p in list(phases.items())[:MAX_PHASES]:
                if not isinstance(p, dict):
                    continue
                v = (verdicts.get(name) or {}).get(mode) or {}
                conv[str(name)] = {
                    "is_attack": name in verdicts, "class2_verdicts": v.get("verdicts"), "blocks": v.get("blocks"),
                    "firewall_drop_pps": p.get("fw_pps"),
                    "network": {"ingress_pps": p.get("in_pps"), "ingress_mbps": p.get("in_mbit"),
                                "nic_rx_dropped": p.get("rx_drops")},
                    "stage1": {"cpu_pct": p.get("s1_cpu"), "rss_max_mb": p.get("s1_rss")},
                    "stage2": {"cpu_pct": p.get("s2_cpu"), "rss_max_mb": p.get("s2_rss")},
                    "system_cpu": {"busy_pct": p.get("sys_cpu"), "softirq_pct": p.get("softirq")},
                    "latency": {"handoff": {"mean_ms": p.get("handoff_mean"), "p95_ms": p.get("handoff_p95")},
                                "inference": {"mean_ms": p.get("inf_mean"), "p95_ms": p.get("inf_p95")}}}
            runs.append({"mode": str(mode), "run": "1", "phases": conv})
    return runs or None


class Report:
    def __init__(self, root, limits, analyze_missing=False, snapshot=None, date=None):
        self.root = root
        self.limits = limits
        self.snapshot = snapshot
        self.target = os.path.dirname(os.path.abspath(root)) if snapshot is not None else find_target(root, date)
        if snapshot is not None:
            self.name = os.path.splitext(os.path.basename(root))[0]
        else:
            self.name = os.path.basename(self.target.rstrip("/")) or "run"
        self.run_id = self.name if ID_RE.match(self.name) else "benchmark"
        self.analyze_missing = analyze_missing
        self.setup = key_values(os.path.join(self.target, "setup.txt")) if snapshot is None else {}
        self.setup_text = (read_text(os.path.join(self.target, "setup.txt"), 64 * 1024) or "") if snapshot is None else ""
        self.sessions = self._load_sessions()
        self.runs = [r for s in self.sessions for r in s.runs]
        self.repeated = len(self.sessions) > 1
        self.params = read_json(os.path.join(self.target, "params.json"), 1024 * 1024) if snapshot is None else None
        record = read_json(os.path.join(self.target, "result.json"), 1024 * 1024) if snapshot is None else None
        self.record = record if isinstance(record, dict) and "status" in record else None
        self.victim = read_json(os.path.join(self.target, "victim_results.json")) if snapshot is None else None
        self.version = (read_json(os.path.join(REPO_DIR, "version.json"), 4096) or {}).get("version")

    def _load_sessions(self):
        if self.snapshot is not None:
            return [Session(None, "snapshot", runs=snapshot_runs(self.snapshot) or [])]
        sessions = []
        subs = real_subdirs(self.target)
        repeat_dirs = [d for d in subs if re.match(r"^s[1-9]\d?$", d)]
        if repeat_dirs:
            for d in sorted(repeat_dirs, key=lambda x: int(x[1:]))[:MAX_SESSIONS]:
                inner = real_subdirs(os.path.join(self.target, d), "session_")
                if inner:
                    sessions.append(Session(os.path.join(self.target, d, inner[-1]), d, self.analyze_missing))
            if sessions:
                return sessions
        return [Session(self.target, "session", self.analyze_missing)]

    def modes(self):
        seen = []
        for r in self.runs:
            m = str(r.get("mode") or "pcap")
            if m not in seen:
                seen.append(m)
        for s in self.sessions:
            for m in s.windows:
                if m not in seen:
                    seen.append(m)
        order = {"kernel": 0, "pcap": 1}
        return sorted(seen, key=lambda m: (order.get(m, 2), m))

    def phase_names(self):
        names = []
        for r in self.runs:
            for n in r["phases"]:
                if n not in names and not n.startswith("limit_"):
                    names.append(n)
        rank = {n: i for i, n in enumerate(PHASE_ORDER)}
        order = {n: i for i, n in enumerate(names)}
        return sorted(names, key=lambda n: (rank.get(n, len(rank)), order[n]))[:MAX_PHASES]

    def phase_value(self, mode, phase, getter):
        vals = []
        for r in self.runs:
            if str(r.get("mode") or "pcap") == mode and phase in r["phases"]:
                vals.append(getter(r["phases"][phase]))
        return mean(vals)

    def window_summary(self, mode, select=None):
        pooled = {}
        for s in self.sessions:
            for k, v in s.windows.get(mode, {}).items():
                if select is None or select(k, v):
                    pooled[f"{s.tag}:{k}"] = v
        return stats.summary(pooled) if pooled else None


# Phase figures

def window_count(p):
    w = num(p.get("windows_received"))
    if w is None:
        return None
    return max(w, num(p.get("anomaly_windows")) or 0) if p.get("is_attack") else w


def verdict_share(p):
    w = window_count(p)
    if not w:
        # Older runs have no per window count; the share of flagged windows is the figure they recorded.
        return num(p.get("class2_rate_pct"))
    return 100.0 * min(num(p.get("class2_verdicts")) or 0, w) / w


def if_share(p):
    w = window_count(p)
    flags = num(p.get("if_flags"))
    return None if not w or flags is None else 100.0 * min(flags, w) / w


# Checks

# Attack types that look like ordinary traffic by rate and structure. Their detection
# rate is listed on its own line without a limit until the two level detection of V17.
DISGUISED_ATTACKS = ("low_slow", "fp_chaos", "conc_low", "slowloris")


def build_checks(rep):
    """List of (name, limit text, {mode: (status, measured text)})."""
    lim = rep.limits
    checks = []
    modes = rep.modes()

    def add(name, limit_text, per_mode):
        checks.append((name, limit_text, per_mode))

    def is_disguised(key, entry):
        return bool(entry.get("attack")) and any(t in key for t in DISGUISED_ATTACKS)

    rec, dis, fa = {}, {}, {}
    for m in modes:
        s = rep.window_summary(m, lambda k, e: not is_disguised(k, e))
        r, f = (s or {}).get("recall"), (s or {}).get("false_positive_rate")
        d = (rep.window_summary(m, is_disguised) or {}).get("recall")
        rec[m] = ("n/a", "not recorded") if r is None else (
            "pass" if r * 100 >= lim["min_recall"] else "fail", pct(r))
        dis[m] = ("n/a", "no disguised attack phase") if d is None else ("info", pct(d))
        fa[m] = ("n/a", "not recorded") if f is None else (
            "pass" if f * 100 <= lim["max_false_alarm"] else "fail", pct(f))
    add("Flood attack windows given a DDoS verdict", f"at least {lim['min_recall']:g}%", rec)
    add("Disguised attack windows given a DDoS verdict (slow, concentrated low rate, "
        "fingerprint chaos, slowloris)", "no limit until V17", dis)
    add("Benign windows given a DDoS verdict", f"at most {lim['max_false_alarm']:g}%", fa)

    def per_mode(fn, limit_ok):
        out = {}
        for m in modes:
            v = fn(m)
            out[m] = ("n/a", "not recorded") if v is None else (("pass" if limit_ok(v[0]) else "fail"), v[1])
        return out

    def nic_drops(m):
        dropped = seen = 0.0
        found = False
        for r in rep.runs:
            if str(r.get("mode") or "pcap") != m:
                continue
            for n, p in r["phases"].items():
                if n.startswith("limit_"):
                    continue
                d = num(dig(p, "network", "nic_rx_dropped"))
                if d is None:
                    continue
                found = True
                dropped += d
                key = "ingress_pps_all" if dig(p, "network", "ingress_pps_all") else "ingress_pps"
                ing, dur = num(dig(p, "network", key)), num(p.get("duration_secs"))
                if ing and dur:
                    seen += ing * dur
        if not found:
            return None
        share = 100.0 * dropped / seen if seen else 0.0
        return share, f"{share:.3f}% ({dropped:.0f} packets)"

    add("Packets dropped by the network card", f"at most {lim['max_nic_drop']:g}%",
        per_mode(nic_drops, lambda v: v <= lim["max_nic_drop"]))

    def capture_share(m):
        cap = tot = 0.0
        for r in rep.runs:
            if str(r.get("mode") or "pcap") != m:
                continue
            for n, p in r["phases"].items():
                if n.startswith("limit_"):
                    continue
                key = "ingress_pps_all" if dig(p, "network", "ingress_pps_all") else "ingress_pps"
                ing, got, dur = dig(p, "network", key), num(p.get("captured_pps")), num(p.get("duration_secs"))
                if num(ing) and got is not None and dur:
                    tot += ing * dur
                    cap += got * dur
        return (100.0 * cap / tot, f"{100.0 * cap / tot:.1f}%") if tot else None

    add("Interface packets seen by the sensor", f"at least {lim['min_capture_share']:g}%",
        per_mode(capture_share, lambda v: v >= lim["min_capture_share"]))

    def probe_loss(m):
        vals = [num(dig(p, "probe", "loss_pct")) for r in rep.runs if str(r.get("mode") or "pcap") == m
                for p in r["phases"].values()]
        vals = [v for v in vals if v is not None]
        return (max(vals), f"{max(vals):.1f}% (worst phase)") if vals else None

    add("Probe packets lost through the gateway", f"at most {lim['max_probe_loss']:g}%",
        per_mode(probe_loss, lambda v: v <= lim["max_probe_loss"]))

    def first_block(m):
        vals = []
        for r in rep.runs:
            if str(r.get("mode") or "pcap") != m:
                continue
            for p in r["phases"].values():
                if p.get("is_fresh") and p.get("is_attack") and num(p.get("first_block_secs")) is not None:
                    vals.append(p["first_block_secs"])
        return (max(vals), f"{max(vals):.1f}s (slowest)") if vals else None

    add("Time from attack start to the first block", f"at most {lim['max_first_block_secs']:g}s",
        per_mode(first_block, lambda v: v <= lim["max_first_block_secs"]))
    return checks


# SVG charts

def esc(text):
    return html.escape(str(text), quote=True)


def series_color(mode, index):
    return PALETTE.get(mode) or EXTRA_COLORS[index % len(EXTRA_COLORS)]


def grouped_bars(labels, series, unit="", log=False):
    """Grouped bar chart. series is a list of (name, values, color). Returns an SVG string or None."""
    W, H, LEFT, RIGHT, TOP, BOTTOM = 760, 330, 62, 14, 30, 134
    vals = [v for _, vs, _ in series for v in vs if v is not None]
    if not labels or not vals:
        return None
    labels = [clip(label, 34) for label in labels]
    plot_w, plot_h = W - LEFT - RIGHT, H - TOP - BOTTOM
    top = charts.nice_max(max(vals))
    if log:
        lo = 0.1
        hi = 10 ** math.ceil(math.log10(max(max(vals), 10)))

        def y(v):
            return TOP + plot_h * (1 - math.log10(max(v, lo) / lo) / math.log10(hi / lo))
        ticks = [10 ** i for i in range(-1, int(math.log10(hi)) + 1)]
    else:
        def y(v):
            return TOP + plot_h * (1 - v / top)
        ticks = [top * i / 4 for i in range(5)]
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="100%" '
           f'font-family="Helvetica, Arial, sans-serif" role="img">']
    for t in ticks:
        yy = y(t)
        lab = f"{t:g}" if t < 10000 else f"{t / 1000:g}k"
        out.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{yy:.1f}" y2="{yy:.1f}" stroke="#dde2ea"/>')
        out.append(f'<text x="{LEFT - 6}" y="{yy + 4:.1f}" font-size="11" text-anchor="end" fill="#5b6472">{lab}</text>')
    if unit:
        out.append(f'<text x="12" y="{TOP + plot_h / 2:.0f}" font-size="11" fill="#5b6472" text-anchor="middle" '
                   f'transform="rotate(-90 12 {TOP + plot_h / 2:.0f})">{esc(unit)}</text>')
    n, k = len(labels), len(series)
    slot = plot_w / n
    bw = min(34.0, slot / (k + 1.2))
    base = TOP + plot_h
    for i, label in enumerate(labels):
        cx = LEFT + slot * (i + 0.5)
        for j, (name, vs, color) in enumerate(series):
            v = vs[i]
            if v is None:
                continue
            x = cx - bw * k / 2 + j * bw
            yy = y(v)
            out.append(f'<rect x="{x:.1f}" y="{yy:.1f}" width="{bw - 1:.1f}" height="{max(base - yy, 0.8):.1f}" '
                       f'fill="{color}" rx="1.5"/>')
        out.append(f'<text x="{cx:.1f}" y="{base + 14}" font-size="10.5" fill="#1a2233" text-anchor="end" '
                   f'transform="rotate(-40 {cx:.1f} {base + 14})">{esc(label)}</text>')
    out.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{base}" y2="{base}" stroke="#8992a3"/>')
    lx = W - RIGHT
    for name, _, color in reversed(series):
        width = 18 + 6.2 * len(name)
        lx -= width
        out.append(f'<rect x="{lx:.0f}" y="8" width="10" height="10" fill="{color}" rx="2"/>'
                   f'<text x="{lx + 15:.0f}" y="17" font-size="11.5" fill="#1a2233">{esc(name)}</text>')
    out.append("</svg>")
    return "\n".join(out)


def line_chart(steps, series_names, unit_x, unit_y):
    """steps: {series: [(x, y)]}. Lines with points, x numeric. Returns an SVG string or None."""
    pts = [p for s in steps.values() for p in s if p[0] is not None and p[1] is not None]
    if not pts:
        return None
    W, H, LEFT, RIGHT, TOP, BOTTOM = 760, 280, 62, 20, 30, 44
    plot_w, plot_h = W - LEFT - RIGHT, H - TOP - BOTTOM
    xmax = charts.nice_max(max(p[0] for p in pts))
    ymax = charts.nice_max(max(p[1] for p in pts))

    def X(v):
        return LEFT + plot_w * v / xmax

    def Y(v):
        return TOP + plot_h * (1 - v / ymax)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="100%" '
           f'font-family="Helvetica, Arial, sans-serif" role="img">']
    for i in range(5):
        t = ymax * i / 4
        out.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{Y(t):.1f}" y2="{Y(t):.1f}" stroke="#dde2ea"/>'
                   f'<text x="{LEFT - 6}" y="{Y(t) + 4:.1f}" font-size="11" text-anchor="end" fill="#5b6472">{t:g}</text>')
        tx = xmax * i / 4
        out.append(f'<text x="{X(tx):.1f}" y="{H - 24}" font-size="11" text-anchor="middle" fill="#5b6472">{tx:g}</text>')
    out.append(f'<text x="{LEFT + plot_w / 2:.0f}" y="{H - 8}" font-size="11" text-anchor="middle" fill="#5b6472">{esc(unit_x)}</text>')
    out.append(f'<text x="12" y="{TOP + plot_h / 2:.0f}" font-size="11" fill="#5b6472" text-anchor="middle" '
               f'transform="rotate(-90 12 {TOP + plot_h / 2:.0f})">{esc(unit_y)}</text>')
    lx = W - 14
    for name, color in reversed(series_names):
        data = sorted(p for p in steps.get(name, []) if p[0] is not None and p[1] is not None)
        if data:
            out.append(f'<polyline fill="none" stroke="{color}" stroke-width="2" points="'
                       + " ".join(f"{X(a):.1f},{Y(b):.1f}" for a, b in data) + '"/>')
            for a, b in data:
                out.append(f'<circle cx="{X(a):.1f}" cy="{Y(b):.1f}" r="3.2" fill="{color}"/>')
        width = 18 + 6.2 * len(name)
        lx -= width
        out.append(f'<rect x="{lx:.0f}" y="8" width="10" height="10" fill="{color}" rx="2"/>'
                   f'<text x="{lx + 15:.0f}" y="17" font-size="11.5" fill="#1a2233">{esc(name)}</text>')
    out.append("</svg>")
    return "\n".join(out)


def spread_chart(metric_labels, per_backend):
    """Each session as a dot, the mean as a bar and the standard deviation as a whisker.

    per_backend: [(name, color, [(values, mean, sd)] per metric)] with values in percent.
    """
    W, H, LEFT, RIGHT, TOP, BOTTOM = 760, 280, 62, 14, 30, 40
    plot_w, plot_h = W - LEFT - RIGHT, H - TOP - BOTTOM

    def Y(v):
        return TOP + plot_h * (1 - v / 100.0)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="100%" '
           f'font-family="Helvetica, Arial, sans-serif" role="img">']
    for i in range(5):
        t = 25 * i
        out.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{Y(t):.1f}" y2="{Y(t):.1f}" stroke="#dde2ea"/>'
                   f'<text x="{LEFT - 6}" y="{Y(t) + 4:.1f}" font-size="11" text-anchor="end" fill="#5b6472">{t}</text>')
    out.append(f'<text x="12" y="{TOP + plot_h / 2:.0f}" font-size="11" fill="#5b6472" text-anchor="middle" '
               f'transform="rotate(-90 12 {TOP + plot_h / 2:.0f})">percent of windows</text>')
    slot = plot_w / max(len(metric_labels), 1)
    k = len(per_backend)
    gap = min(60.0, slot / (k + 1))
    drawn = False
    for i, label in enumerate(metric_labels):
        cx = LEFT + slot * (i + 0.5)
        out.append(f'<text x="{cx:.1f}" y="{H - 16}" font-size="11.5" fill="#1a2233" text-anchor="middle">{esc(label)}</text>')
        for j, (name, color, cells) in enumerate(per_backend):
            values, m, sd = cells[i]
            if not values:
                continue
            drawn = True
            x = cx + (j - (k - 1) / 2) * gap
            out.append(f'<rect x="{x - 9:.1f}" y="{Y(m * 100):.1f}" width="18" height="{max(TOP + plot_h - Y(m * 100), 0.8):.1f}" '
                       f'fill="{color}" fill-opacity="0.28" rx="1.5"/>')
            if sd is not None:
                lo, hi = max(m - sd, 0) * 100, min(m + sd, 1) * 100
                out.append(f'<line x1="{x:.1f}" x2="{x:.1f}" y1="{Y(lo):.1f}" y2="{Y(hi):.1f}" stroke="{color}" stroke-width="2"/>'
                           f'<line x1="{x - 5:.1f}" x2="{x + 5:.1f}" y1="{Y(lo):.1f}" y2="{Y(lo):.1f}" stroke="{color}" stroke-width="2"/>'
                           f'<line x1="{x - 5:.1f}" x2="{x + 5:.1f}" y1="{Y(hi):.1f}" y2="{Y(hi):.1f}" stroke="{color}" stroke-width="2"/>')
            for n, v in enumerate(values):
                out.append(f'<circle cx="{x + ((n % 5) - 2) * 2.5:.1f}" cy="{Y(v * 100):.1f}" r="3.4" fill="{color}"/>')
    lx = W - RIGHT
    for name, color, _ in reversed(per_backend):
        width = 18 + 6.2 * len(name)
        lx -= width
        out.append(f'<rect x="{lx:.0f}" y="8" width="10" height="10" fill="{color}" rx="2"/>'
                   f'<text x="{lx + 15:.0f}" y="17" font-size="11.5" fill="#1a2233">{esc(name)}</text>')
    out.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{TOP + plot_h}" y2="{TOP + plot_h}" stroke="#8992a3"/>')
    out.append("</svg>")
    return "\n".join(out) if drawn else None


# HTML pieces

CSS = """
@page { size: A4 portrait; margin: 18mm 12mm 16mm 12mm; background: #f4f6f9;
  @bottom-left { content: "FLOD System, benchmark report, RUNID"; font-family: "DejaVu Sans Mono", monospace; font-size: 7pt; color: #8992a3; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-family: "DejaVu Sans Mono", monospace; font-size: 7pt; color: #8992a3; } }
:root { --sans: "Inter", "Segoe UI", "Helvetica Neue", "DejaVu Sans", sans-serif; --mono: "Cascadia Mono", "Consolas", "DejaVu Sans Mono", monospace; }
* { box-sizing: border-box; }
body { margin: 0; background: #f4f6f9; color: #1a2233; font-family: var(--sans); font-size: 10pt; }
h1, h2, h3, p { margin: 0; }
.block { break-inside: avoid; page-break-inside: avoid; margin-bottom: 5mm; }
.card { background: #ffffff; border: 1px solid #dde2ea; border-radius: 3pt; padding: 10pt 12pt; }
h2 { font-size: 12.5pt; font-weight: 600; letter-spacing: -0.01em; }
.label { font-family: var(--mono); font-size: 7pt; letter-spacing: 0.1em; color: #8992a3; text-transform: uppercase; }
.desc { margin-top: 2pt; margin-bottom: 7pt; font-size: 8.5pt; line-height: 1.5; color: #5b6472; }
.caption { margin-top: 4pt; font-size: 8pt; line-height: 1.45; color: #5b6472; }
.empty { padding: 10pt; text-align: center; color: #8992a3; font-size: 8.5pt; background: #f4f6f9; border-radius: 2pt; }
.header { padding-bottom: 9pt; border-bottom: 1px solid #dde2ea; }
.tag { font-family: var(--mono); font-size: 7.5pt; letter-spacing: 0.12em; color: #2563eb; }
.title { font-size: 20pt; font-weight: 600; letter-spacing: -0.01em; line-height: 1.1; margin-top: 5pt; }
.subtitle { margin-top: 5pt; font-size: 8.5pt; line-height: 1.5; color: #5b6472; }
.meta { margin-top: 6pt; font-family: var(--mono); font-size: 7.5pt; color: #5b6472; }
.meta b { color: #8992a3; font-weight: 400; }
.tiles { display: flex; gap: 6pt; margin-bottom: 5mm; }
.tile { flex: 1; background: #ffffff; border: 1px solid #dde2ea; border-radius: 3pt; padding: 8pt 10pt; }
.tile-value { font-size: 16pt; font-weight: 600; margin-top: 3pt; }
.tile-sub { font-size: 7.5pt; color: #5b6472; margin-top: 2pt; }
.pass { color: #15803d; } .fail { color: #b91c1c; } .na { color: #8992a3; }
.summary-list { margin: 6pt 0 0; padding-left: 14pt; font-size: 8.8pt; line-height: 1.55; }
table { width: 100%; border-collapse: collapse; font-size: 7.8pt; }
th { font-family: var(--mono); font-size: 6.8pt; letter-spacing: 0.05em; color: #8992a3; text-transform: uppercase;
  text-align: left; padding: 3pt 4pt; border-bottom: 1px solid #dde2ea; font-weight: 400; }
td { padding: 3.5pt 4pt; border-bottom: 1px solid #edf0f4; vertical-align: top; }
td.r, th.r { text-align: right; }
tr:last-child td { border-bottom: none; }
td.k { color: #5b6472; width: 32%; }
.badge { font-family: var(--mono); font-size: 7pt; letter-spacing: 0.06em; text-transform: uppercase; }
.swatch { display: inline-block; width: 6pt; height: 6pt; border-radius: 1pt; margin-right: 4pt; }
.note { margin-top: 8pt; font-size: 8pt; line-height: 1.5; color: #5b6472; text-align: center; }
"""


def section(title, desc, body, extra_class=""):
    return (f'<div class="card block {extra_class}"><h2>{esc(title)}</h2>'
            + (f'<p class="desc">{esc(desc)}</p>' if desc else '<div style="height:6pt"></div>')
            + body + "</div>")


def empty(text=NOT_RECORDED):
    return f'<div class="empty">{esc(text)}</div>'


def table(headers, rows, right=()):
    head = "".join(f'<th class="{"r" if i in right else ""}">{esc(h)}</th>' for i, h in enumerate(headers))
    body = ""
    for row in rows:
        cells = ""
        for i, c in enumerate(row):
            cls = "r" if i in right else ""
            cells += f'<td class="{cls}">{c}</td>'
        body += f"<tr>{cells}</tr>"
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def badge(status, text=None):
    word = {"pass": "Pass", "fail": "Fail", "info": "Listed"}.get(status, "n/a")
    return f'<span class="badge {status if status in ("pass", "fail") else "na"}">{esc(text or word)}</span>'


def chart_block(title, caption, svg):
    body = svg if svg else empty()
    return (f'<div class="card block"><h2>{esc(title)}</h2><div style="height:6pt"></div>{body}'
            + (f'<p class="caption">{esc(caption)}</p>' if svg else "") + "</div>")


def label_of(mode):
    return BACKEND_LABEL.get(mode, clip(mode, 24))


# Report body

def summary_section(rep, checks):
    modes = rep.modes()
    statuses = [st for _, _, per in checks for st, _ in per.values()]
    passed, failed = statuses.count("pass"), statuses.count("fail")
    recorded = passed + failed
    if not rep.runs and not any(s.windows for s in rep.sessions):
        overall, cls, sub = "No data", "na", "no benchmark figures were found"
    elif not recorded:
        overall, cls, sub = "No checks", "na", "no check had data"
    elif failed:
        overall, cls, sub = "Needs a look", "fail", f"{failed} of {recorded} checks failed"
    else:
        overall, cls, sub = "All passed", "pass", f"{passed} of {recorded} checks passed"
    tiles = [f'<div class="tile"><div class="label">Overall</div><div class="tile-value {cls}">{esc(overall)}</div>'
             f'<div class="tile-sub">{esc(sub)}</div></div>']
    lines = []
    for m in modes[:2]:
        s = rep.window_summary(m)
        if not s:
            continue
        tiles.append(f'<div class="tile"><div class="label">{esc(label_of(m))} detection</div>'
                     f'<div class="tile-value">{pct(s.get("recall"))}</div>'
                     f'<div class="tile-sub">attack windows caught, {pct(s.get("false_positive_rate"))} false alarms</div></div>')
        lines.append(f"{label_of(m)}: {pct(s.get('recall'))} of attack windows received a DDoS verdict, "
                     f"{pct(s.get('false_positive_rate'))} of benign windows did, over {s.get('windows', 0)} windows.")
    phases = rep.phase_names()
    attack = sum(1 for n in phases if any(r["phases"].get(n, {}).get("is_attack") for r in rep.runs))
    intro = (f"This benchmark ran {len(rep.runs)} run(s) on {', '.join(label_of(m) for m in modes) or 'no recorded backend'}"
             f" across {len(phases)} traffic phases ({attack} with an attack, {len(phases) - attack} without)"
             + (f", repeated in {len(rep.sessions)} sessions" if rep.repeated else "") + "."
             ) if rep.runs else "No per run results were found in this folder."
    what = ("It measured how many windows of attack traffic the gateway called a DDoS, how many harmless windows it "
            "wrongly called one, how fast it reacted, and what the capture, CPU, memory and delay cost.")
    items = "".join(f"<li>{esc(t)}</li>" for t in [intro, what] + lines)
    items += f"<li>{esc(sub)}. The limits behind the checks are starting points, listed in the Checks section.</li>"
    return f'<div class="tiles block">{"".join(tiles)}</div>' + section("Summary", "", f'<ul class="summary-list">{items}</ul>')


def setup_section(rep):
    rows = []

    def add(k, v):
        if v not in (None, ""):
            rows.append([esc(k), esc(clip(v))])

    add("Run", rep.run_id)
    if rep.snapshot is not None:
        add("Source", "saved figures file, not the full session folder")
    if rep.record:
        add("Lab Control entry", rep.record.get("entry_id"))
        add("Status", rep.record.get("status"))
        add("Exit code", rep.record.get("exit_code"))
        for key, label in (("started", "Started"), ("ended", "Ended")):
            if num(rep.record.get(key)) is not None and 0 < rep.record[key] < 4e9:
                add(label, datetime.fromtimestamp(rep.record[key], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"))
    starts = sorted(p["start"] for r in rep.runs for p in r["phases"].values() if isinstance(p.get("start"), str))
    add("Started", starts[0].split(".")[0] + " UTC" if starts else rep.setup.get("started"))
    add("Backends", ", ".join(f"{label_of(m)} ({sum(1 for r in rep.runs if str(r.get('mode') or 'pcap') == m)} run(s))"
                              for m in rep.modes()) or None)
    add("Sessions", len(rep.sessions) if rep.repeated else None)
    add("FLOD version (this checkout)", rep.version)
    for line in rep.setup_text.splitlines()[:80]:
        if re.match(r"^ddos_stage1 \S+", line):
            add("Sensor version on the gateway", line.split(None, 1)[1].strip())
            break
    add("Floors applied to every run", rep.setup.get("floors"))
    cal = [r.get("calibration") for r in rep.runs if isinstance(r.get("calibration"), dict)]
    for m in rep.modes():
        rf = mean([c.get("rate_floor") for r, c in ((r, r.get("calibration")) for r in rep.runs)
                   if isinstance(c, dict) and str(r.get("mode") or "pcap") == m])
        ef = mean([c.get("entropy_floor") for r, c in ((r, r.get("calibration")) for r in rep.runs)
                   if isinstance(c, dict) and str(r.get("mode") or "pcap") == m])
        if rf is not None or ef is not None:
            add(f"Floors in use, {label_of(m)}", f"rate {fmt(rf, '.1f')}, entropy {fmt(ef, '.4f')}")
    if not cal and not rep.setup.get("floors"):
        add("Floors", "not recorded")
    info = {}
    for r in rep.runs:
        for k, v in (r.get("info") or {}).items():
            if k in RUN_INFO_KEYS and k not in info and not SECRETISH.search(k):
                info[k] = v
    for k in RUN_INFO_KEYS:
        if k in info:
            add(k.replace("_", " ").capitalize(), info[k])
    cfg = key_values(os.path.join(rep.target, "config_1.env"))
    for k in SETUP_KEYS:
        if k in cfg and k not in ("CALIBRATE_FIXED_FLAGS",):
            add(f"Setting {k}", cfg[k])
    if isinstance(rep.params, dict):
        for k, v in list(rep.params.items())[:12]:
            if ID_RE.match(str(k)) and not SECRETISH.search(str(k)):
                add(f"Parameter {k}", v)
    models = [l.split() for l in rep.setup_text.splitlines()[:40] if re.match(r"^[0-9a-f]{64}\s", l)]
    for h, path in [(m[0], m[-1]) for m in models]:
        add(f"Model {os.path.basename(path)}", h[:12] + "...")
    body = table(["Setting", "Value"], rows) if rows else empty()
    return section("Backends and settings", "What was run and how it was set up.", body)


def checks_section(rep, checks):
    modes = rep.modes()
    if not modes or not checks:
        return section("Checks", "Pass or fail against the limits below.", empty())
    head = ["Check", "Limit"] + [label_of(m) for m in modes]
    rows = []
    for name, limit, per in checks:
        cells = [esc(name), esc(limit)]
        for m in modes:
            st, text = per.get(m, ("n/a", "not recorded"))
            cells.append(f"{badge(st)} {esc(text)}")
        rows.append(cells)
    return section("Checks", "Each check is judged on the figures the run recorded. The limits are starting points, "
                   "not proven values, and can be changed when the report is made.", table(head, rows))


def recall_shares(rep, mode):
    """Per attack phase: (phase, windows, share counted by the check, share on received windows only)."""
    out = []
    for s in rep.sessions:
        for key, p in s.windows.get(mode, {}).items():
            name = key.split(":", 1)[-1]
            if not p.get("attack") or any(t in name for t in DISGUISED_ATTACKS):
                continue
            received = p.get("windows", 0)
            counted = max(received, p.get("flagged", 0))
            verdicts = min(p.get("verdicts", 0), counted)
            if counted:
                out.append((name, received, 100.0 * verdicts / counted,
                            100.0 * min(verdicts, received) / received if received else None))
    return out


def check_details_section(rep):
    modes = rep.modes()
    lim = rep.limits
    blocks = []
    shares = {m: recall_shares(rep, m) for m in modes}
    names = sorted({n for m in modes for n, *_ in shares[m]
                    if any(x[0] == n and x[2] < lim["min_recall"] for mm in modes for x in shares[mm])})
    if names:
        rows = []
        for n in names:
            cells = [esc(clip(n, 40))]
            for m in modes:
                hit = [x for x in shares[m] if x[0] == n]
                if not hit:
                    cells.append("n/a")
                elif hit[0][3] is None:
                    cells.append(f"{hit[0][2]:.1f}% of {hit[0][1]}")
                else:
                    cells.append(f"{hit[0][2]:.1f}% of {hit[0][1]} (received only {hit[0][3]:.1f}%)")
            rows.append(cells)
        blocks.append("<h3>Flood phases below the recall limit</h3>" + table(["Phase"] + [label_of(m) for m in modes], rows))
    own = []
    for m in modes:
        on_received = [x for x in shares[m] if x[3] is not None]
        recv_total = sum(x[1] for x in on_received)
        if recv_total:
            recv_hits = sum(x[1] * x[3] / 100 for x in on_received)
            own.append(f"{label_of(m)} {recv_hits / recv_total * 100:.1f}%")
    if own:
        blocks.append('<p class="desc">The recall check counts the larger of the received windows and the windows the '
                      'sensor flagged as the size of a phase. Counting only the received windows gives '
                      + esc(", ".join(own)) + " for the flood phases.</p>")
    if any("pulse" in n for n in names):
        blocks.append('<p class="desc">A pulse phase sends short bursts with long quiet gaps. Windows in a gap still count '
                      'as attack windows, so a pulse phase is not expected to reach the recall limit.</p>')
    probe_rows = []
    for r in rep.runs:
        m = str(r.get("mode") or "pcap")
        for n, p in r["phases"].items():
            loss = num(dig(p, "probe", "loss_pct"))
            if n.startswith("limit_") or loss is None or loss <= lim["max_probe_loss"]:
                continue
            probe_rows.append([esc(label_of(m)), esc(clip(n, 40)), f"{loss:.1f}%", fmt(dig(p, "probe", "sent"), ".0f"),
                               fmt(dig(p, "probe", "mean_ms"), ".0f"), fmt(p.get("blocks"), ".0f"),
                               fmt(dig(p, "network", "ingress_pps"), ",.0f"), fmt(dig(p, "network", "egress_pps"), ",.0f")])
    if probe_rows:
        blocks.append("<h3>Phases above the probe loss limit</h3>" + table(
            ["Backend", "Phase", "Probes lost", "Probes sent", "Mean RTT ms", "Blocks", "In pps", "Out pps"],
            probe_rows, right=(2, 3, 4, 5, 6, 7)))
        blocks.append('<p class="desc">A phase with no block and far fewer packets leaving the gateway than entering it '
                      'shows the forwarding path queueing behind the flood. One probe is worth more than 1% of a '
                      'phase that sent fewer than 100.</p>')
    floors = {}
    for r in rep.runs:
        cal = r.get("calibration") or {}
        if num(cal.get("rate_floor")) is not None or num(cal.get("entropy_floor")) is not None:
            floors[str(r.get("mode") or "pcap")] = (cal.get("rate_floor"), cal.get("entropy_floor"))
    if len(floors) > 1 and len(set(floors.values())) > 1:
        rows = [[esc(label_of(m)), fmt(a, ".1f"), fmt(b, ".4f")] for m, (a, b) in sorted(floors.items())]
        blocks.append("<h3>Calibrated floors differ between the backends</h3>" + table(
            ["Backend", "Rate sigma floor", "Entropy sigma floor"], rows, right=(1, 2)))
        blocks.append('<p class="desc">The detection figures of the backends were measured with different floors, so '
                      'gaps between them reflect the floors as well as the backends.</p>')
    if not blocks:
        return ""
    return section("Check details", "The figures behind the checks that failed or came close.", "".join(blocks))


def detection_table(rep):
    modes = rep.modes()
    rows = []
    for m in modes:
        s = rep.window_summary(m)
        if s:
            rows.append([esc(label_of(m)), pct(s.get("recall")), pct(s.get("false_positive_rate")),
                         pct(s.get("precision")), pct(s.get("accuracy")), str(s.get("windows", 0))])
    if not rows:
        return section("Detection", "Window level figures per backend.", empty())
    return section("Detection", "Every window of an attack phase counts as an attack window and every other window as "
                   "benign, so these are indicative figures.",
                   table(["Backend", "Attack caught", "False alarms", "Precision", "Accuracy", "Windows"], rows,
                         right=(1, 2, 3, 4, 5)))


def phase_table(rep):
    modes = rep.modes()
    phases = rep.phase_names()
    if not phases or not modes:
        return section("Results by phase", "", empty())
    head = ["Phase"]
    for m in modes:
        head += [f"{label_of(m)} verdicts", "new blocks", "first block", "dropped /s"]
    rows = []
    for n in phases:
        row = [esc(n)]
        for m in modes:
            share = rep.phase_value(m, n, verdict_share)
            blocks = rep.phase_value(m, n, lambda p: p.get("blocks"))
            fb = rep.phase_value(m, n, lambda p: p.get("first_block_secs"))
            dropped = rep.phase_value(m, n, lambda p: p.get("firewall_drop_pps"))
            attack = rep.phase_value(m, n, lambda p: 1.0 if p.get("is_attack") else 0.0)
            if fb is not None:
                first = fmt(fb, ".1f", "s")
            elif attack:
                first = "not timed" if blocks else "no block"
            else:
                first = "none needed" if not blocks else "not timed"
            row += [fmt(share, ".1f", "%"), fmt(blocks, ".0f"), first, fmt(dropped, ",.0f")]
        rows.append(row)
    return section("Results by phase", "Share of the phase's windows given a DDoS verdict, the blocks placed during the "
                   "phase, the time to the first block and the packets per second the firewall dropped. A benign phase "
                   "should read close to 0%, an attack phase close to 100%. A block lasts an hour, so later attack phases "
                   "place fewer new blocks, and the time to the first block is only measured on the first phase "
                   "after a quiet period (\"not timed\" elsewhere, \"no block\" when the phase placed none). The "
                   "dropped column counts packets the firewall and XDP threw away, including sources blocked earlier.",
                   table(head, rows, right=tuple(range(1, len(head)))))


def performance_table(rep):
    modes = rep.modes()
    metrics = (("Interface packets per second", lambda p: dig(p, "network", "ingress_pps"), ".0f"),
               ("Sensor packets per second", lambda p: p.get("captured_pps"), ".0f"),
               ("Firewall drops per second", lambda p: p.get("firewall_drop_pps"), ".0f"),
               ("Stage 1 CPU, percent of a core", lambda p: dig(p, "stage1", "cpu_pct"), ".1f"),
               ("Stage 2 CPU, percent of a core", lambda p: dig(p, "stage2", "cpu_pct"), ".1f"),
               ("Whole gateway CPU, percent", lambda p: dig(p, "system_cpu", "busy_pct"), ".1f"),
               ("Stage 1 memory, MB", lambda p: dig(p, "stage1", "rss_max_mb"), ".0f"),
               ("Stage 2 memory, MB", lambda p: dig(p, "stage2", "rss_max_mb"), ".0f"),
               ("Handoff delay, mean ms", lambda p: dig(p, "latency", "handoff", "mean_ms"), ".2f"),
               ("Packet delay through the gateway, p95 ms", lambda p: dig(p, "probe", "p95_ms"), ".2f"))
    rows = []
    for label, getter, spec in metrics:
        cells = []
        for m in modes:
            vals = [mean([getter(r["phases"][n]) for n in r["phases"] if not n.startswith("limit_")])
                    for r in rep.runs if str(r.get("mode") or "pcap") == m]
            cells.append(fmt(mean(vals), spec))
        if any(c != "n/a" for c in cells):
            rows.append([esc(label)] + cells)
    if not rows:
        return section("Cost of running", "Averages over all phases.", empty())
    return section("Cost of running", "Averages over all phases and runs of each backend.",
                   table(["Figure"] + [label_of(m) for m in modes], rows, right=tuple(range(1, len(modes) + 1))))


def limits_section(rep):
    series, names, rows = {}, [], []
    for i, m in enumerate(rep.modes()):
        for r in [r for r in rep.runs if str(r.get("mode") or "pcap") == m]:
            for profile, entry in (r.get("limits") or {}).items():
                if not isinstance(entry, dict):
                    continue
                name = f"{label_of(m)} {profile}"
                color = series_color(m, i) if profile == "small" else "#a78bfa" if m == "kernel" else "#b8a03a"
                if (name, color) not in names:
                    names.append((name, color))
                pts = [(num(s.get("target_pps")) or num(s.get("ingress_pps")), num(s.get("ingress_pps")))
                       for s in entry.get("steps", []) if isinstance(s, dict)]
                series.setdefault(name, []).extend(pts)
                rows.append([esc(label_of(m)), esc(profile), fmt(entry.get("peak_pps"), ",.0f"),
                             fmt(entry.get("peak_mbps"), ".0f"), fmt(entry.get("loss_free_pps"), ",.0f"),
                             esc(clip(", ".join(entry.get("first_loss_reasons") or []) or "none seen", 60))])
    if not rows:
        return section("Gateway limits", "Packet rate ladder.", empty("Not recorded in this run (no limit ladder was set)."))
    svg = line_chart(series, names, "target packets per second", "packets per second at the interface")
    body = table(["Backend", "Profile", "Peak pps", "Peak Mbit/s", "Loss free pps", "First loss"], rows, right=(2, 3, 4)) + \
        (f'<div style="height:6pt"></div>{svg}<p class="caption">Each point is one step of the ladder. The line shows how '
         f'much of the requested rate reached the interface. A line that bends away from the diagonal marks where the '
         f'gateway or the lab stopped keeping up.</p>' if svg else "")
    return section("Gateway limits", "Highest rate each backend handled without loss, from the limit ladder.", body)


def charts_sections(rep):
    modes = rep.modes()
    phases = rep.phase_names()
    out = []
    if not modes or not phases:
        return [chart_block("Diagrams", "", None)]

    def series_for(names, getter):
        return [(label_of(m), [rep.phase_value(m, n, getter) for n in names], series_color(m, i))
                for i, m in enumerate(modes)]

    def is_attack(n):
        return any(r["phases"].get(n, {}).get("is_attack") for r in rep.runs)

    attack = [n for n in phases if is_attack(n)]
    benign = [n for n in phases if not is_attack(n)]
    specs = [
        ("Attack windows given a DDoS verdict", "Higher is better. Each bar is the share of an attack phase's windows that "
         "the gateway called a DDoS. A low bar means the attack went unrecognised for part of the phase. Runs from "
         "before windows were counted show the share of sensor flagged windows instead.",
         attack, verdict_share, "percent of windows", False),
        ("Benign windows given a DDoS verdict", "Lower is better. Each bar is the share of a harmless phase's windows that "
         "were wrongly called a DDoS. Bars near zero mean ordinary and crowd traffic was left alone.",
         benign, verdict_share, "percent of windows", False),
        ("Windows flagged by the Isolation Forest", "The second model flags traffic unlike anything it was trained on. "
         "High bars on harmless phases suggest the model and the lab's settings no longer match.",
         phases, if_share, "percent of windows", False),
        ("Time from attack start to the first DDoS verdict", "Shorter is better. Only attacks that start from silence "
         "have this figure.", [n for n in phases if any(r["phases"].get(n, {}).get("first_class2_secs") is not None for r in rep.runs)],
         lambda p: p.get("first_class2_secs"), "seconds", False),
        ("Time from attack start to the first block", "Shorter is better. A block stops the source at the firewall.",
         [n for n in phases if any(r["phases"].get(n, {}).get("first_block_secs") is not None for r in rep.runs)],
         lambda p: p.get("first_block_secs"), "seconds", False),
        ("Traffic reaching the gateway", "Packets per second counted at the network interface. It shows how heavy "
         "each phase was.", phases, lambda p: dig(p, "network", "ingress_pps"), "packets per second", False),
        ("Packets dropped by the firewall", "Packets per second thrown away by the block and rate limit rules. "
         "It is high while an attack is being held back.", phases, lambda p: p.get("firewall_drop_pps"),
         "packets per second", False),
        ("Sensor CPU", "How much of one CPU core the capture stage used. The kernel backend counts packets inside "
         "the network stack, so the whole gateway figure below carries the fair comparison.", phases,
         lambda p: dig(p, "stage1", "cpu_pct"), "percent of one core", False),
        ("Classifier CPU", "CPU used by the Python stage that classifies windows and enforces blocks.", phases,
         lambda p: dig(p, "stage2", "cpu_pct"), "percent of one core", False),
        ("Whole gateway CPU", "Busy share of all gateway CPUs, including work done in the network stack.", phases,
         lambda p: dig(p, "system_cpu", "busy_pct"), "percent", False),
        ("Memory of the two stages", "Largest resident memory of the capture stage during each phase.", phases,
         lambda p: dig(p, "stage1", "rss_max_mb"), "MB", False),
        ("Time to hand a window to the classifier", "Delay between the sensor closing a window and the classifier "
         "receiving it. The scale is logarithmic.", phases, lambda p: dig(p, "latency", "handoff", "mean_ms"),
         "milliseconds, log scale", True),
        ("Delay a packet sees through the gateway", "Round trip time of probe packets, 95th percentile. Lower "
         "means legitimate users notice less.", phases, lambda p: dig(p, "probe", "p95_ms"), "milliseconds", False),
    ]
    missing = []
    for title, caption, names, getter, unit, log in specs:
        svg = grouped_bars(names, series_for(names, getter), unit, log) if names else None
        if svg:
            out.append(chart_block(title, caption, svg))
        else:
            missing.append(title)
    if missing:
        out.append(section("Diagrams without data", "", empty(NOT_RECORDED[:-1] + " for: " + "; ".join(missing) + ".")))
    return out


def spread_section(rep):
    if not rep.repeated:
        return ""
    sessions = [s.figures() for s in rep.sessions]
    if not any(sessions):
        return section("Spread across sessions", "", empty())
    agg = spread.aggregate(sessions)
    modes = [m for m in ("kernel", "pcap") if any(m in s for s in sessions)]
    metric_names = {"recall": "Attack caught", "false_positive_rate": "False alarms", "precision": "Precision",
                    "accuracy": "Accuracy"}
    rows = []
    for m in modes:
        for metric in spread.METRICS:
            cell = agg["backends"][m][metric]
            rows.append([esc(label_of(m)), esc(metric_names[metric]),
                         esc(", ".join(f"{v * 100:.1f}%" for v in cell["values"]) or "n/a"),
                         pct(cell["mean"]), pct(cell["sd"])])
    per_backend = [(label_of(m), series_color(m, i), [(agg["backends"][m][k]["values"], agg["backends"][m][k]["mean"],
                                                         agg["backends"][m][k]["sd"]) for k in spread.METRICS])
                   for i, m in enumerate(modes)]
    svg = spread_chart([metric_names[k] for k in spread.METRICS], [(n, c, [(v, mu if mu is not None else 0, sd)
                       for v, mu, sd in cells]) for n, c, cells in per_backend])
    body = table(["Backend", "Figure", "Each session", "Mean", "Spread (sd)"], rows, right=(3, 4))
    if len(modes) == 2:
        pr = []
        for metric in spread.METRICS:
            p = agg["paired"][metric]
            pr.append([esc(metric_names[metric]), pct(p["mean"]), pct(p["sd"]),
                       esc(", ".join(f"{v * 100:+.1f}" for v in p["values"]) or "n/a")])
        body += '<div style="height:8pt"></div>' + table(
            ["Kernel minus libpcap", "Mean", "Spread (sd)", "Each session (points)"], pr, right=(1, 2))
    if svg:
        body += ('<div style="height:8pt"></div>' + svg + '<p class="caption">Dots are single sessions, the pale bar is '
                 'the mean and the whisker is one standard deviation. Short whiskers mean the sessions agree. With '
                 'fewer than two sessions the spread cannot be estimated.</p>')
    return section("Spread across sessions", f"The same benchmark repeated {len(rep.sessions)} times with the same "
                   "floors and model files.", body)


def victim_section(rep):
    data = rep.victim
    if not isinstance(data, list) or not data:
        return ""
    rows = []
    for run in data[:MAX_RUNS]:
        if not isinstance(run, dict):
            continue
        label = "Unprotected" if run.get("protected") is False else label_of(str(run.get("mode") or ""))
        for ph in (run.get("phases") or [])[:MAX_PHASES]:
            if not isinstance(ph, dict):
                continue
            clients = list((ph.get("client") or {}).values())
            ok = mean([c.get("success_pct") for c in clients if isinstance(c, dict)])
            p95 = mean([c.get("p95_ms") for c in clients if isinstance(c, dict)])
            if ok is None and p95 is None:
                continue
            rows.append([esc(label), esc(clip(ph.get("phase"), 40)), fmt(ok, ".1f", "%"), fmt(p95, ".0f")])
    if not rows:
        return ""
    return section("Client view", "Requests answered and their delay as the victim's clients saw them.",
                   table(["Run", "Phase", "Requests answered", "p95 ms"], rows[:60], right=(2, 3)))


def build_html(rep):
    checks = build_checks(rep)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    css = CSS.replace("RUNID", rep.run_id.replace('"', ""))
    head = (f'<div class="header block"><div class="tag">FLOD SYSTEM, SIMULATED LAB ENVIRONMENT</div>'
            f'<div class="title">Benchmark report</div>'
            f'<p class="subtitle">Adaptive two stage Layer 4 volumetric DDoS mitigation gateway. Run {esc(rep.run_id)}.</p>'
            f'<div class="meta"><b>RUN</b> {esc(rep.run_id)} &nbsp; <b>GENERATED</b> {esc(generated)}'
            f'{" &nbsp; <b>FLOD</b> " + esc(rep.version) if rep.version else ""}</div></div>')
    parts = [head, summary_section(rep, checks), setup_section(rep), checks_section(rep, checks),
             check_details_section(rep), detection_table(rep), phase_table(rep), performance_table(rep), spread_section(rep)]
    parts += charts_sections(rep)
    parts += [limits_section(rep), victim_section(rep)]
    parts.append('<p class="note">All results come from a simulated lab environment. A single run is not a proven '
                 'figure: repeat the benchmark before relying on a number.</p>')
    rendered, degraded = [], []
    for part in parts:
        m = re.search(r"<h2>(.*?)</h2>", part)
        if not m:
            continue
        title = html.unescape(m.group(1))
        (degraded if 'class="empty"' in part else rendered).append(title)
    page = f'<!doctype html><html><head><meta charset="utf-8"><style>{css}</style></head><body>{"".join(parts)}</body></html>'
    return page, rendered, degraded


# Rendering

class Unavailable(Exception):
    """WeasyPrint cannot be used. code is the exit code."""

    def __init__(self, message, code):
        super().__init__(message)
        self.code = code


def render_pdf(html_text, output):
    try:
        from weasyprint import HTML
    except ImportError:
        raise Unavailable("WeasyPrint is not installed. Install it with: pip install weasyprint "
                          "(stage2/requirements.txt pins the tested version).", 3)
    except OSError as exc:
        raise Unavailable(f"WeasyPrint is installed but a system library it needs is missing ({exc}). "
                          "Install Pango (for example the pango or libpango package).", 4)
    import logging
    logging.getLogger("weasyprint").setLevel(logging.ERROR)
    logging.getLogger("fontTools").setLevel(logging.ERROR)
    directory = os.path.dirname(os.path.abspath(output))
    if os.path.islink(output):
        raise ReportError(f"{output} is a symlink, refusing to overwrite it")
    fd, tmp = tempfile.mkstemp(prefix=".benchmark_report.", suffix=".tmp", dir=directory)
    os.close(fd)
    try:
        HTML(string=html_text).write_pdf(tmp)
        os.chmod(tmp, 0o644)
        os.replace(tmp, output)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# Backfill

BACKFILL_OUT = os.path.join("reports", "benchmark-backfill")
BENCHMARK_ENTRIES = ("benchmark-live", "benchmark-repeat-sessions")
RUN_DIR_RE = re.compile(r"^[a-z0-9]+_run\d{1,3}$")
LABCTL_RE = re.compile(r"^(\d{8})-(\d{6})-([A-Za-z0-9_-]{1,80})$")
SNAPSHOT_RE = re.compile(r"^(live_model|benchmark)_(\d{8})([A-Za-z0-9]{0,4})\.json$")
MAX_SOURCE_ENTRIES = 2000


def classify(source, name):
    """(kind, id, date, time) for a benchmark entry, or (None, reason, None, None) to skip."""
    path = os.path.join(source, name)
    if os.path.islink(path):
        return None, "symlink", None, None
    if os.path.isfile(path):
        m = SNAPSHOT_RE.match(name)
        if m:
            return "snapshot", name[:-5], m.group(2), "000000"
        if name.endswith(".json"):
            return None, "saved statistics, not a benchmark session", None, None
        return None, "not a benchmark session (a loose file)", None, None
    if not os.path.isdir(path):
        return None, "not a benchmark session", None, None
    m = STAMP_RE.match(name)
    if m:
        return ("compare" if m.group(1) == "compare" else "session"), name, m.group(2)[:8], m.group(2)[9:15]
    names = set(os.listdir(path)) if os.access(path, os.R_OK) else set()
    labctl = LABCTL_RE.match(name)
    if labctl and "result.json" in names:
        record = read_json(os.path.join(path, "result.json"), 1024 * 1024)
        entry = record.get("entry_id") if isinstance(record, dict) else None
        if entry in BENCHMARK_ENTRIES:
            return "labctl", name, labctl.group(1), labctl.group(2)
        return None, f"Lab Control run of '{clip(entry, 40)}', not a benchmark", None, None
    has_run = any(RUN_DIR_RE.match(n) for n in names)
    if has_run or "results.json" in names or "setup.txt" in names:
        m2 = re.search(r"(\d{8})", name)
        stamp = m2.group(1) if m2 else "00000000"
        return "session", name, stamp, "000000"
    return None, "not a benchmark session", None, None


def inventory(kind, path):
    """Short description of the input files found."""
    if kind == "snapshot":
        return "1 saved figures file"
    known = [n for n in ("results.json", "report.txt", "victim_results.json", "setup.txt", "summary.txt",
                         "result.json", "log.txt") if os.path.isfile(os.path.join(path, n))]
    try:
        names = os.listdir(path)
    except OSError:
        names = []
    runs = [n for n in names if RUN_DIR_RE.match(n)]
    sessions = [n for n in names if re.match(r"^s[1-9]\d?$", n)]
    parts = list(known)
    if runs:
        parts.append(f"{len(runs)} run dir(s)")
    if sessions:
        parts.append(f"{len(sessions)} session dir(s)")
    return ", ".join(parts) or "none"


def is_tracked_clear(path):
    """True when path is inside this repository and git ignores it (so a PDF beside it is not committed)."""
    import subprocess
    real = os.path.realpath(path)
    if not real.startswith(REPO_DIR + os.sep):
        return False
    try:
        git = "/usr/bin/git" if os.path.exists("/usr/bin/git") else "git"
        done = subprocess.run([git, "-C", REPO_DIR, "check-ignore", "-q", "--", real], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def export_dir():
    """The folder reports may be exported to besides the repository: ~/Downloads, or FLOD_REPORT_EXPORT_DIR."""
    return os.path.realpath(os.environ.get("FLOD_REPORT_EXPORT_DIR") or os.path.expanduser("~/Downloads"))


def allowed_out(out):
    real = os.path.realpath(out)
    tmp = os.path.realpath(tempfile.gettempdir())
    bases = (os.path.realpath(REPO_DIR), tmp, "/tmp", export_dir())
    return any(real == base or real.startswith(base + os.sep) for base in bases)


def list_dates(sources):
    """[{"date": "YYYY-MM-DD", "count": n}] for the benchmarks found in the sources, newest first."""
    counts = {}
    for source in sources:
        try:
            names = sorted(os.listdir(source))[:MAX_SOURCE_ENTRIES]
        except OSError:
            continue
        for name in names:
            if name.startswith("."):
                continue
            kind, _, day, _ = classify(source, name)
            if kind is not None and re.fullmatch(r"\d{8}", day or "") and day != "00000000":
                counts[day] = counts.get(day, 0) + 1
    return [{"date": f"{d[:4]}-{d[4:6]}-{d[6:]}", "count": n} for d, n in sorted(counts.items(), reverse=True)]


def backfill(sources, out, force, limits, only_dates=None, to_out=False):
    """Write one PDF per benchmark found in the sources. Returns (rows, skipped).
    With only_dates (a set of YYYYMMDD) only benchmarks of those days get a PDF.
    With to_out every PDF goes into out, not beside the benchmark's data."""
    rows, skipped = [], []
    os.makedirs(out, exist_ok=True)
    for source in sources:
        try:
            names = sorted(os.listdir(source))[:MAX_SOURCE_ENTRIES]
        except OSError as exc:
            skipped.append((source, f"cannot read the folder ({exc.strerror})"))
            continue
        for name in names:
            if name.startswith("."):
                continue
            kind, ident, date, hms = classify(source, name)
            if kind is None:
                skipped.append((os.path.join(os.path.basename(source.rstrip("/")), name), ident))
                continue
            if only_dates and date not in only_dates:
                continue
            path = os.path.join(source, name)
            row = {"id": ident, "date": f"{date[:4]}-{date[4:6]}-{date[6:]}" + (f" {hms[:2]}:{hms[2:4]}" if hms != "000000" else ""),
                   "files": inventory(kind, path), "rendered": 0, "degraded": 0, "size": "", "result": "", "pdf": ""}
            in_place = kind != "snapshot" and not to_out and is_tracked_clear(path)
            pdf = os.path.join(path, OUTPUT_NAME) if in_place else os.path.join(
                out, f"{date}-{hms}-{re.sub(r'[^A-Za-z0-9_.-]', '_', ident)}.pdf")
            row["pdf"] = pdf
            if os.path.exists(pdf) and not force:
                row["result"] = "ok, kept the existing PDF (use --force to replace it)"
                row["size"] = f"{os.path.getsize(pdf) / 1024:.0f} KB"
                rows.append(row)
                continue
            try:
                if kind == "snapshot":
                    rep = Report(path, limits, snapshot=read_json(path) or {})
                else:
                    rep = Report(path, limits, analyze_missing=True)
                page, rendered, degraded = build_html(rep)
                render_pdf(page, pdf)
                row["rendered"], row["degraded"] = len(rendered), len(degraded)
                row["size"] = f"{os.path.getsize(pdf) / 1024:.0f} KB"
                row["result"] = "ok" if len(rendered) > 4 and len(degraded) < len(rendered) else \
                    f"degraded, little data: {', '.join(degraded[:3])}" if degraded else "ok"
            except Unavailable:
                raise
            except Exception as exc:  # one benchmark must not stop the rest
                row["result"] = f"failed: {clip(exc.__class__.__name__ + ': ' + str(exc), 120)}"
            rows.append(row)
    return rows, skipped


def summary_markdown(rows, skipped):
    ok = sum(1 for r in rows if not r["result"].startswith("failed"))
    lines = ["# Benchmark report backfill", "",
             f"{len(rows)} benchmark(s) found, {ok} rendered or kept, {len(rows) - ok} failed, {len(skipped)} skipped.", "",
             "| Benchmark | Date | Input files | Sections rendered | Sections degraded | PDF size | Result |",
             "|-|-|-|-|-|-|-|"]
    for r in rows:
        lines.append(f"| {r['id']} | {r['date']} | {r['files']} | {r['rendered']} | {r['degraded']} | "
                     f"{r['size'] or 'n/a'} | {r['result']} |")
    if skipped:
        lines += ["", "Skipped entries:", ""] + [f"- {name}: {why}" for name, why in skipped]
    return "\n".join(lines) + "\n"


def run_backfill(args, limits):
    sources = args.source or [os.path.join(REPO_DIR, "benchmark-live-results"), os.path.join(REPO_DIR, "docs", "data"),
                              os.path.join(REPO_DIR, "runs")]
    sources = [s.rstrip("/") or "/" for s in sources]
    if args.out and (args.out == "~" or args.out.startswith("~/")):
        args.out = os.path.expanduser(args.out)
    for value in sources + [args.out or ""]:
        if value and (not PATH_RE.match(value) or value.startswith("-")):
            print("make_benchmark_report: a path may only use letters, digits and _ . / @ : + -", file=sys.stderr)
            return 2
    if not args.source:
        sources = [s for s in sources if os.path.isdir(s)]
    out = args.out or os.path.join(REPO_DIR, BACKFILL_OUT)
    if not allowed_out(out):
        print("make_benchmark_report: --out must be inside the repository, the temporary directory "
              "or the Downloads folder", file=sys.stderr)
        return 2
    for s in sources:
        if not os.path.isdir(s):
            print(f"make_benchmark_report: {s} is not a directory", file=sys.stderr)
            return 2
    try:
        rows, skipped = backfill(sources, out, args.force, limits, only_dates=set(args.date or []),
                                 to_out=bool(args.out))
    except Unavailable as exc:
        print(f"make_benchmark_report: {exc}", file=sys.stderr)
        return exc.code
    if args.date and not rows:
        print("make_benchmark_report: no benchmark found on " + ", ".join(
            f"{d[:4]}-{d[4:6]}-{d[6:]}" for d in args.date), file=sys.stderr)
        return 1
    text = summary_markdown(rows, skipped)
    print(text)
    summary = os.path.join(out, "backfill_summary.md")
    if not os.path.islink(summary):
        with open(summary, "w", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if any(r["result"].startswith("failed") for r in rows) else 0


def _date_arg(value):
    """YYYY-MM-DD as the YYYYMMDD used in benchmark names; an empty value means no date."""
    if value in (None, ""):
        return None
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", value)
    if not m:
        raise argparse.ArgumentTypeError("the date must look like 2026-12-30")
    return "".join(m.groups())


def parse_args(argv):
    p = argparse.ArgumentParser(description="Write benchmark_report.pdf for a finished benchmark.")
    p.add_argument("run_dir", nargs="?", help="session or comparison directory, or the folder holding them")
    p.add_argument("--output", help="PDF file to write (default: <run_dir>/benchmark_report.pdf)")
    p.add_argument("--backfill", action="store_true", help="write one PDF per past benchmark found in the sources")
    p.add_argument("--source", action="append", help="folder to search with --backfill (repeatable; default: "
                   "benchmark-live-results, docs/data and runs in the repository)")
    p.add_argument("--out", help="folder for the PDFs of benchmarks whose own folder is tracked by git "
                   f"(default: {BACKFILL_OUT} in the repository)")
    p.add_argument("--force", action="store_true", help="replace PDFs that already exist")
    p.add_argument("--date", type=_date_arg, action="append", help="only benchmarks of this day, YYYY-MM-DD "
                   "(repeatable; default: all dates; for a folder of benchmarks, the newest one of each day)")
    p.add_argument("--list-dates", action="store_true", help="print the dates that have benchmarks as JSON and exit")
    p.add_argument("--min-recall", type=float, default=DEFAULT_LIMITS["min_recall"])
    p.add_argument("--max-false-alarm", type=float, default=DEFAULT_LIMITS["max_false_alarm"])
    p.add_argument("--min-capture-share", type=float, default=DEFAULT_LIMITS["min_capture_share"])
    p.add_argument("--max-probe-loss", type=float, default=DEFAULT_LIMITS["max_probe_loss"])
    p.add_argument("--max-nic-drop", type=float, default=DEFAULT_LIMITS["max_nic_drop"])
    p.add_argument("--max-first-block-secs", type=float, default=DEFAULT_LIMITS["max_first_block_secs"])
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    limits = {"min_recall": args.min_recall, "max_false_alarm": args.max_false_alarm,
              "min_capture_share": args.min_capture_share, "max_probe_loss": args.max_probe_loss,
              "max_nic_drop": args.max_nic_drop, "max_first_block_secs": args.max_first_block_secs}
    if args.list_dates:
        sources = args.source or [os.path.join(REPO_DIR, "benchmark-live-results"),
                                  os.path.join(REPO_DIR, "docs", "data"), os.path.join(REPO_DIR, "runs")]
        print(json.dumps(list_dates([s for s in sources if os.path.isdir(s)])))
        return 0
    if args.backfill:
        return run_backfill(args, limits)
    if not args.run_dir:
        print("make_benchmark_report: give a run directory, or use --backfill", file=sys.stderr)
        return 2
    for value in (args.run_dir, args.output):
        if value is not None and not PATH_RE.match(value):
            print("make_benchmark_report: the path may only use letters, digits and _ . / @ : + -", file=sys.stderr)
            return 2
    if args.run_dir.startswith("-") or (args.output or "").startswith("-"):
        print("make_benchmark_report: a path may not start with a dash", file=sys.stderr)
        return 2
    if os.path.islink(args.run_dir.rstrip("/") or "/") or not os.path.isdir(args.run_dir):
        print(f"make_benchmark_report: {args.run_dir} is not a directory (or is a symlink)", file=sys.stderr)
        return 2
    if args.output and len(args.date or []) > 1:
        print("make_benchmark_report: --output works with one date only", file=sys.stderr)
        return 2
    status = 0
    for day in args.date or [None]:
        try:
            rep = Report(args.run_dir.rstrip("/") or "/", limits, date=day)
            output = args.output or os.path.join(rep.target, OUTPUT_NAME)
            html_text, _, _ = build_html(rep)
            render_pdf(html_text, output)
        except Unavailable as exc:
            print(f"make_benchmark_report: {exc}", file=sys.stderr)
            return exc.code
        except ReportError as exc:
            print(f"make_benchmark_report: {exc}", file=sys.stderr)
            status = 1
            continue
        except OSError as exc:
            print(f"make_benchmark_report: could not write the report: {exc}", file=sys.stderr)
            status = 1
            continue
        print(f"wrote {output}")
    return status


if __name__ == "__main__":
    sys.exit(main())
