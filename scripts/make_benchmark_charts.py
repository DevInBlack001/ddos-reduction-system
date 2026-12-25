#!/usr/bin/env python3
"""Draw the benchmark charts used in docs/benchmark-backends.md as SVG files.

    python3 scripts/make_benchmark_charts.py docs/data/benchmark_20261224.json docs/images \
        [docs/data/live_model_20261224.json]

The optional second data file (from parse_live_model_stats.py) adds the charts
of the models as they ran during the benchmark.

Each chart is a grouped bar chart with the kernel backend and libpcap side by
side. Read only apart from the SVG files it writes.
"""
import json
import math
import os
import sys
from xml.sax.saxutils import escape

KERNEL = "#2a6fdb"
PCAP = "#d9822b"
INK = "#24292f"
DIM = "#6e7781"
GRID = "#d8dee4"
W, H = 900, 380
LEFT, RIGHT, TOP, BOTTOM = 70, 20, 50, 120


def nice_max(v):
    if v <= 0:
        return 1.0
    p = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * p:
            return m * p
    return 10 * p


def grouped_bars(title, subtitle, labels, kernel, pcap, unit="", log=False):
    plot_w, plot_h = W - LEFT - RIGHT, H - TOP - BOTTOM
    vals = [v for v in kernel + pcap if v is not None]
    top = nice_max(max(vals) if vals else 1)
    if log:
        lo = 0.1
        hi = 10 ** math.ceil(math.log10(max(max(vals), 10)))

        def y(v):
            v = max(v, lo)
            return TOP + plot_h * (1 - math.log10(v / lo) / math.log10(hi / lo))
        ticks = [10 ** i for i in range(-1, int(math.log10(hi)) + 1)]
    else:
        def y(v):
            return TOP + plot_h * (1 - v / top)
        ticks = [top * i / 4 for i in range(5)]
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" '
         f'font-family="sans-serif" role="img" aria-label="{escape(title)}">',
         f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
         f'<text x="{LEFT}" y="22" font-size="15" font-weight="600" fill="{INK}">{escape(title)}</text>',
         f'<text x="{LEFT}" y="40" font-size="11" fill="{DIM}">{escape(subtitle)}</text>']
    for t in ticks:
        yy = y(t)
        lab = f"{t:g}" if t < 10000 else f"{t / 1000:g}k"
        s.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{yy:.1f}" y2="{yy:.1f}" stroke="{GRID}"/>')
        s.append(f'<text x="{LEFT - 6}" y="{yy + 4:.1f}" font-size="10" text-anchor="end" fill="{DIM}">{lab}</text>')
    if unit:
        s.append(f'<text x="14" y="{TOP + plot_h / 2}" font-size="10" fill="{DIM}" '
                 f'transform="rotate(-90 14 {TOP + plot_h / 2})" text-anchor="middle">{escape(unit)}</text>')
    n = len(labels)
    slot = plot_w / n
    bw = min(16 if n > 8 else 36, slot / 2.6)
    base = TOP + plot_h
    for i, lab in enumerate(labels):
        cx = LEFT + slot * (i + 0.5)
        for j, (series, color, name) in enumerate(((kernel, KERNEL, "kernel"), (pcap, PCAP, "libpcap"))):
            v = series[i]
            if v is None:
                continue
            x = cx - bw + j * bw
            yy = y(v)
            s.append(f'<rect x="{x:.1f}" y="{yy:.1f}" width="{bw - 1:.1f}" height="{max(base - yy, 0.5):.1f}" '
                     f'fill="{color}"><title>{escape(lab)}, {name}: {v:g}</title></rect>')
        s.append(f'<text x="{cx:.1f}" y="{base + 12}" font-size="9" fill="{INK}" text-anchor="end" '
                 f'transform="rotate(-40 {cx:.1f} {base + 12})">{escape(lab)}</text>')
    s.append(f'<line x1="{LEFT}" x2="{W - RIGHT}" y1="{base}" y2="{base}" stroke="{DIM}"/>')
    s.append(f'<rect x="{W - 190}" y="12" width="10" height="10" fill="{KERNEL}"/>'
             f'<text x="{W - 175}" y="21" font-size="11" fill="{INK}">kernel</text>'
             f'<rect x="{W - 120}" y="12" width="10" height="10" fill="{PCAP}"/>'
             f'<text x="{W - 105}" y="21" font-size="11" fill="{INK}">libpcap</text>')
    s.append("</svg>")
    return "\n".join(s)


def write(outdir, name, svg):
    with open(os.path.join(outdir, name), "w") as f:
        f.write(svg + "\n")
    print("wrote", name)


def main():
    data = json.load(open(sys.argv[1]))
    outdir = sys.argv[2]
    run = data["run"]
    sub = f"{run}, one run per backend, simulated lab environment"
    v = data["verdicts"]
    names = list(v)
    write(outdir, "bench-verdicts.svg", grouped_bars(
        "DDoS verdicts per attack phase", sub, names,
        [v[n]["kernel"]["verdicts"] for n in names], [v[n]["pcap"]["verdicts"] for n in names], "windows"))
    write(outdir, "bench-blocks.svg", grouped_bars(
        "Blocks per attack phase", sub, names,
        [v[n]["kernel"]["blocks"] for n in names], [v[n]["pcap"]["blocks"] for n in names], "addresses"))
    ph = data["phases"]
    pnames = list(ph["kernel"])
    metrics = [
        ("in_pps", "Ingress packets per second", "pps", False),
        ("fw_pps", "Firewall drops per second", "pps", False),
        ("s1_cpu", "Stage 1 CPU", "percent of one core", False),
        ("s2_cpu", "Stage 2 CPU", "percent of one core", False),
        ("sys_cpu", "Whole gateway CPU", "percent", False),
        ("s1_rss", "Stage 1 memory", "MB", False),
        ("s2_rss", "Stage 2 memory", "MB", False),
        ("handoff_mean", "Stage 2 handoff latency, mean", "ms, log scale", True),
        ("handoff_p95", "Stage 2 handoff latency, 95th percentile", "ms, log scale", True),
        ("inf_mean", "Inference time, mean", "ms", False),
        ("inf_p95", "Inference time, 95th percentile", "ms", False),
        ("rx_drops", "NIC receive drops", "packets", False),
    ]
    for key, title, unit, log in metrics:
        write(outdir, f"bench-perf-{key.replace('_', '-')}.svg", grouped_bars(
            title + " per phase", sub, pnames,
            [ph["kernel"][p].get(key) for p in pnames], [ph["pcap"][p].get(key) for p in pnames], unit, log))


def live_charts(path, outdir, sub):
    data = json.load(open(path))
    runs = data["runs"]
    k, c = runs["kernel"], runs["pcap"]

    def rate(p, num):
        w = max(p.get("windows", 0), p.get("flagged", 0)) if p["attack"] else p.get("windows", 0)
        return round(100.0 * min(p.get(num, 0), w) / w, 2) if w else 0.0

    attack = [n for n in k if k[n]["attack"]]
    benign = [n for n in k if not k[n]["attack"]]
    write(outdir, "live-detection-rate.svg", grouped_bars(
        "Share of attack phase windows given a DDoS verdict", sub, attack,
        [rate(k[n], "verdicts") for n in attack], [rate(c[n], "verdicts") for n in attack], "percent of windows"))
    write(outdir, "live-false-alarm-rate.svg", grouped_bars(
        "Share of benign phase windows given a DDoS verdict", sub, benign,
        [rate(k[n], "verdicts") for n in benign], [rate(c[n], "verdicts") for n in benign], "percent of windows"))
    names = list(k)
    write(outdir, "live-isolation-forest-flags.svg", grouped_bars(
        "Share of windows flagged by the Isolation Forest", sub, names,
        [rate(k[n], "if_flags") for n in names], [rate(c[n], "if_flags") for n in names], "percent of windows"))
    timed = [n for n in attack if "first_verdict_s" in k[n] and "first_verdict_s" in c[n]]
    write(outdir, "live-time-to-first-verdict.svg", grouped_bars(
        "Time from phase start to the first DDoS verdict", sub, timed,
        [k[n]["first_verdict_s"] for n in timed], [c[n]["first_verdict_s"] for n in timed], "seconds"))
    blocked = [n for n in attack if "first_block_s" in k[n] and "first_block_s" in c[n]]
    write(outdir, "live-time-to-first-block.svg", grouped_bars(
        "Time from phase start to the first block", sub, blocked,
        [k[n]["first_block_s"] for n in blocked], [c[n]["first_block_s"] for n in blocked], "seconds"))
    sm = data["summary"]
    labels = ["recall", "precision", "accuracy", "false positive rate", "false negative rate"]
    keys = ["recall", "precision", "accuracy", "false_positive_rate", "false_negative_rate"]
    write(outdir, "live-summary.svg", grouped_bars(
        "Window level recall, precision, accuracy and error rates", sub, labels,
        [round(100 * sm["kernel"][x], 2) for x in keys], [round(100 * sm["pcap"][x], 2) for x in keys], "percent"))


def main_live():
    if len(sys.argv) > 3:
        data = json.load(open(sys.argv[1]))
        live_charts(sys.argv[3], sys.argv[2], f"{data['run']}, one run per backend, simulated lab environment")


if __name__ == "__main__":
    main_live()
    main()
