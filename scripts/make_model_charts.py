#!/usr/bin/env python3
"""Draw the model statistics charts as SVG files.

    python3 scripts/make_model_charts.py docs/data/model_stats_20261225.json docs/images/20261225

The data file holds each model's metadata figures and the leave one session out
confusion matrices. Read only apart from the SVG files it writes.
"""
import json
import os
import sys
from xml.sax.saxutils import escape

INK, DIM, GRID = "#24292f", "#6e7781", "#d8dee4"
BLUE, ORANGE, GREEN, RED = "#2a6fdb", "#d9822b", "#2f9e5b", "#c23b3b"
W = 900


def svg(h, title, sub, body, label):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" width="{W}" height="{h}" '
            f'font-family="sans-serif" role="img" aria-label="{escape(label)}">\n'
            f'<rect width="{W}" height="{h}" fill="#ffffff"/>\n'
            f'<text x="70" y="22" font-size="15" font-weight="600" fill="{INK}">{escape(title)}</text>\n'
            f'<text x="70" y="40" font-size="11" fill="{DIM}">{escape(sub)}</text>\n{body}</svg>\n')


def hbars(title, sub, rows, unit, mx):
    """rows: (label, value, colour)."""
    body, y = [], 64
    for name, v, colour in rows:
        w = max(2.0, v / mx * 560)
        body.append(f'<text x="240" y="{y + 15}" font-size="12" text-anchor="end" fill="{INK}">{escape(name)}</text>'
                    f'<rect x="250" y="{y}" width="{w:.1f}" height="22" rx="3" fill="{colour}"/>'
                    f'<text x="{256 + w:.1f}" y="{y + 16}" font-size="12" fill="{DIM}">{v:,.1f}{unit}</text>')
        y += 34
    return svg(y + 14, title, sub, "\n".join(body), title)


def grouped(title, sub, labels, series, unit, mx):
    """series: (name, values, colour)."""
    body, y = [], 64
    for i, lab in enumerate(labels):
        body.append(f'<text x="240" y="{y + 20}" font-size="12" text-anchor="end" fill="{INK}">{escape(lab)}</text>')
        for j, (name, vals, colour) in enumerate(series):
            w = max(2.0, vals[i] / mx * 560)
            yy = y + j * 24
            body.append(f'<rect x="250" y="{yy}" width="{w:.1f}" height="20" rx="3" fill="{colour}"/>'
                        f'<text x="{256 + w:.1f}" y="{yy + 15}" font-size="12" fill="{DIM}">{vals[i]:,.1f}{unit}</text>')
        y += 24 * len(series) + 14
    lx = 250
    for name, _, colour in series:
        body.append(f'<rect x="{lx}" y="{y + 4}" width="12" height="12" rx="2" fill="{colour}"/>'
                    f'<text x="{lx + 18}" y="{y + 14}" font-size="12" fill="{INK}">{escape(name)}</text>')
        lx += 190
    return svg(y + 30, title, sub, "\n".join(body), title)


def confusion(title, sub, classes, m):
    cell, x0, y0 = 150, 250, 90
    body = [f'<text x="{x0 + 1.5 * cell}" y="68" font-size="12" text-anchor="middle" fill="{DIM}">Predicted class</text>']
    for j, c in enumerate(classes):
        body.append(f'<text x="{x0 + j * cell + cell / 2}" y="84" font-size="12" text-anchor="middle" fill="{INK}">{escape(c)}</text>')
    for i, c in enumerate(classes):
        total = sum(m[i])
        body.append(f'<text x="{x0 - 10}" y="{y0 + i * 70 + 40}" font-size="12" text-anchor="end" fill="{INK}">{escape(c)}</text>')
        for j in range(3):
            share = m[i][j] / total
            shade = int(255 - 90 * share) if i == j else int(255 - 190 * share)
            fill = f"rgb({shade},{min(255, shade + 20)},255)" if i == j else f"rgb(255,{shade},{shade})"
            body.append(f'<rect x="{x0 + j * cell}" y="{y0 + i * 70}" width="{cell - 4}" height="66" rx="3" fill="{fill}"/>'
                        f'<text x="{x0 + j * cell + cell / 2 - 2}" y="{y0 + i * 70 + 30}" font-size="15" font-weight="600" text-anchor="middle" fill="{INK}">{m[i][j]:,}</text>'
                        f'<text x="{x0 + j * cell + cell / 2 - 2}" y="{y0 + i * 70 + 50}" font-size="12" text-anchor="middle" fill="{INK}">{100 * share:.1f}% of true {escape(c)}</text>')
    body.append(f'<text x="30" y="{y0 + 105}" font-size="12" fill="{DIM}" transform="rotate(-90 30 {y0 + 105})" text-anchor="middle">True class</text>')
    return svg(y0 + 230, title, sub, "\n".join(body), title)


def write(outdir, name, text):
    with open(os.path.join(outdir, name), "w") as f:
        f.write(text)
    print("wrote", name)


def main():
    d = json.load(open(sys.argv[1]))
    out = sys.argv[2]
    os.makedirs(out, exist_ok=True)
    sub = d["run"]
    m = d["models"]
    rf, gb, iso = m["Random Forest"], m["Second model"], m["Isolation Forest"]
    classes = d["classes"]
    write(out, "model-accuracy.svg", hbars(
        "Leave one session out accuracy", sub + ". The Isolation Forest is unlabelled and has none.",
        [("Random Forest (" + rf["detail"] + ")", 100 * rf["accuracy"], BLUE),
         ("Second model (" + gb["detail"] + ")", 100 * gb["accuracy"], ORANGE)], "%", 100))
    recall = lambda c: [100 * c[i][i] / sum(c[i]) for i in range(3)]
    write(out, "model-recall-by-class.svg", grouped(
        "Recall by class, leave one session out", sub, classes,
        [("Random Forest", recall(rf["confusion"]), BLUE), ("Second model", recall(gb["confusion"]), ORANGE)], "%", 100))
    write(out, "model-confusion-random-forest.svg", confusion(
        "Random Forest confusion matrix", sub + ", leave one session out, " + f"{rf['rows']:,} rows", classes, rf["confusion"]))
    write(out, "model-confusion-second-model.svg", confusion(
        "Second model confusion matrix", sub + ", leave one session out, " + f"{gb['rows']:,} rows", classes, gb["confusion"]))
    write(out, "model-isolation-forest.svg", hbars(
        "Isolation Forest outlier rate on held out sessions",
        sub + f". Contamination {iso['contamination']}, fitted on {iso['rows']:,} benign rows.",
        [("Benign windows flagged", 100 * iso["benign_flag_rate"], GREEN),
         ("DDoS windows flagged", 100 * iso["ddos_flag_rate"], RED)], "%", 100))
    b, a = d["spoof_verdicts_before"], d["spoof_verdicts_after"]
    write(out, "model-spoof-verdicts.svg", grouped(
        f"Random Forest class given to {d['spoof_rows']:,} randomized spoof flood rows",
        "Deployed 24 Dec model against the 25 Dec retrain. The retrained rows were part of its training set, so this is not held out.",
        classes, [("24 Dec model", [b[c] for c in classes], ORANGE), ("25 Dec retrain", [a[c] for c in classes], BLUE)], "%", 100))


if __name__ == "__main__":
    main()
