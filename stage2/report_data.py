"""
report_data.py: aggregates the `logs`/`metrics_history` tables and live
enforcement state into the plain-data context the PDF incident report
renders from. No HTML or PDF concerns live here.
"""

import math
import re
import time
import uuid

import config
import db
import state
import enforcement

# "Released" marks an enforcement action being lifted, not a traffic
# classification, so it is excluded from the mix, the per-window chart, and
# the timeline. "Rate Limited (Flash Crowd)" is its own row in the mix but
# folds into "Rate Limited" for the stacked per-window chart, since giving it
# a fifth sliver there is unreadable at typical volumes. "Anomalous" (V7) is
# the Isolation Forest flagging a window the RandomForest called Normal or
# Flash Crowd as unlike anything either model has seen, kept as its own
# slice rather than folded in, since it is a distinct signal, not a variant
# of an existing one, see stage2/ipc_receiver.py.
TRAFFIC_CLASSES = ["Normal", "Flash Crowd", "Anomalous", "Rate Limited (Flash Crowd)", "Rate Limited", "Blocked"]
STACK_CLASSES = ["Normal", "Flash Crowd", "Anomalous", "Rate Limited", "Blocked"]
SEVERITY_ORDER = ["Blocked", "Rate Limited", "Rate Limited (Flash Crowd)", "Flash Crowd", "Anomalous", "Normal"]

COLORS = {
    "Normal": "#5b93a8",
    "Flash Crowd": "#dcc257",
    "Anomalous": "#a78bfa",
    "Rate Limited": "#d99a4a",
    "Rate Limited (Flash Crowd)": "#e3d67e",
    "Blocked": "#c8493c",
}

MAX_BUCKETS = 180
BUCKET_STEPS_SECONDS = (60, 300, 900, 1800, 3600, 7200, 21600, 43200, 86400)
MAX_LIST_ROWS = 10
MAX_PHASES = 4


def _pick_bucket_seconds(hours: float) -> int:
    span = max(hours, 1 / 60) * 3600
    for step in BUCKET_STEPS_SECONDS:
        if span / step <= MAX_BUCKETS:
            return step
    return BUCKET_STEPS_SECONDS[-1]


def _nice_ceiling(value: float) -> float:
    """Round up to a visually clean axis maximum: 1/2/5 x a power of ten."""
    if value <= 0:
        return 1.0
    exp = math.floor(math.log10(value))
    for mult in (1, 2, 5, 10):
        candidate = mult * (10 ** exp)
        if candidate >= value:
            return float(candidate)
    return float(10 ** (exp + 1))


def _fmt_int(n) -> str:
    return f"{int(n):,}"


def _fmt_time(epoch: float) -> str:
    return time.strftime("%H:%M", time.gmtime(epoch))


def _bucket_time(bucket_idx: int, bucket_seconds: int) -> float:
    return bucket_idx * bucket_seconds


def _rate_threshold(mean_r, sigma_r, k):
    return (mean_r or 0.0) + (k or 2.0) * (sigma_r or 0.0)


def _entropy_threshold(mean_h, sigma_h, k):
    return max(0.0, (mean_h or 0.0) - (k or 2.0) * (sigma_h or 0.0))


# (column, label, unit, decimals) for the system performance table.
_SYSTEM_ROWS = (
    ("cpu_pct", "Host CPU", "%", 1),
    ("mem_pct", "Host memory in use", "%", 1),
    ("load1", "Load average (1 minute)", "", 2),
    ("stage1_cpu_pct", "Sensor CPU (one core is 100%)", "%", 1),
    ("stage1_rss_mb", "Sensor memory", "MB", 0),
    ("stage2_cpu_pct", "Classifier CPU (one core is 100%)", "%", 1),
    ("stage2_rss_mb", "Classifier memory", "MB", 0),
)
_LATENCY_ROWS = (
    ("handoff_p95_ms", "Sensor to classifier handoff, p95"),
    ("inference_p95_ms", "Model inference, p95"),
    ("window_to_rule_p95_ms", "Window close to rule applied, p95"),
)


def _system_summary(since, until):
    """Average and peak of the stored system samples in [since, until], as
    display rows, plus the receive loss and latency rows. Empty when no sample
    falls in the window."""
    cols = [c for c, *_ in _SYSTEM_ROWS] + ["loss_ratio", "ingress_pps", "egress_pps"] + [c for c, _ in _LATENCY_ROWS]
    select = ", ".join(f"AVG({c}), MAX({c})" for c in cols)
    try:
        conn = db.connect()
        try:
            row = conn.execute(
                f"SELECT COUNT(*), {select} FROM system_samples WHERE timestamp BETWEEN ? AND ?",
                (since, until),
            ).fetchone()
        finally:
            conn.close()
    except Exception:
        return {"samples": 0, "rows": [], "loss": None, "latency": []}
    if not row or not row[0]:
        return {"samples": 0, "rows": [], "loss": None, "latency": []}
    stats = {c: (row[1 + 2 * i], row[2 + 2 * i]) for i, c in enumerate(cols)}

    def fmt(value, decimals):
        return "n/a" if value is None else f"{value:,.{decimals}f}"

    rows = [{"label": label, "avg": f"{fmt(stats[c][0], d)} {u}".strip() if stats[c][0] is not None else "n/a",
             "peak": f"{fmt(stats[c][1], d)} {u}".strip() if stats[c][1] is not None else "n/a"}
            for c, label, u, d in _SYSTEM_ROWS]
    loss_avg, loss_peak = stats["loss_ratio"]
    loss = None
    if loss_avg is not None:
        loss = {"avg": f"{loss_avg * 100:.2f}%", "peak": f"{loss_peak * 100:.2f}%"}
    insufficient = "Insufficient samples"
    latency = [{"label": label,
                "avg": fmt(stats[c][0], 2) + " ms" if stats[c][0] is not None else insufficient,
                "peak": fmt(stats[c][1], 2) + " ms" if stats[c][1] is not None else insufficient}
               for c, label in _LATENCY_ROWS]
    return {
        "samples": row[0], "rows": rows, "loss": loss, "latency": latency,
        "loss_raw": (loss_avg, loss_peak),
        "ingress_peak": fmt(stats["ingress_pps"][1], 0), "egress_peak": fmt(stats["egress_pps"][1], 0),
    }


MAX_INTERFACE_SAMPLE_ROWS = 2_000_000


def _natural_key(name):
    """Sort key that orders enp2s0 before enp10s0."""
    return [int(part) if part.isdigit() else part for part in re.split(r"(\d+)", name)]


def _pct(value, decimals=2):
    return "Not measured" if value is None else f"{value * 100:.{decimals}f}%"


def _interface_rows(since, until, capture_loss=None):
    """Per interface rows and the merged rows over [since, until], from the
    stored interface samples. Empty lists when no sample falls in the window.

    capture_loss is the (average, peak) whole-capture loss ratio for the
    window, used for the merged ingress row since both backends measure it."""
    try:
        conn = db.connect()
        try:
            samples = conn.execute(
                "SELECT timestamp, name, direction, rate, packets, loss, unusual FROM interface_samples "
                "WHERE timestamp BETWEEN ? AND ? ORDER BY timestamp, id LIMIT ?",
                (since, until, MAX_INTERFACE_SAMPLE_ROWS),
            ).fetchall()
        finally:
            conn.close()
    except Exception:
        return [], []
    if not samples:
        return [], []

    per = {}       # (direction, name) -> accumulators
    ticks = {}     # (direction, timestamp) -> [rate sum, [(rate, loss)], interfaces]
    for ts, name, direction, rate, packets, loss, unusual in samples:
        acc = per.setdefault((direction, name), {"rates": [], "losses": [], "total": 0, "last": None, "unusual": 0})
        acc["rates"].append(rate)
        acc["unusual"] += 1 if unusual else 0
        if loss is not None:
            acc["losses"].append(loss)
        # Packets seen: sum of the rises of the cumulative counter. A fall
        # means the sensor restarted, so the new value counts from zero.
        if acc["last"] is None:
            acc["total"] += 0
        elif packets >= acc["last"]:
            acc["total"] += packets - acc["last"]
        else:
            acc["total"] += packets
        acc["last"] = packets
        tick = ticks.setdefault((direction, ts), [0.0, [], 0])
        tick[0] += rate
        tick[1].append((rate, loss))
        tick[2] += 1

    side_avg = {}
    for (direction, _), acc in per.items():
        side_avg[direction] = side_avg.get(direction, 0.0) + sum(acc["rates"]) / len(acc["rates"])

    rows = []
    for direction in ("ingress", "egress"):
        for (d, name), acc in sorted(per.items(), key=lambda kv: _natural_key(kv[0][1])):
            if d != direction:
                continue
            avg = sum(acc["rates"]) / len(acc["rates"])
            losses = acc["losses"]
            rows.append({
                "name": name,
                "side": direction.capitalize(),
                "avg_rate": f"{avg:,.1f}",
                "peak_rate": f"{max(acc['rates']):,.1f}",
                "share": f"{(avg / side_avg[direction] * 100) if side_avg[direction] > 0 else 0:.0f}%",
                "packets": _fmt_int(acc["total"]),
                "avg_loss": _pct(sum(losses) / len(losses)) if losses else "Not measured",
                "peak_loss": _pct(max(losses)) if losses else "Not measured",
                # Share of the stored readings above the interface's own normal. Egress has none.
                "above_normal": _pct(acc["unusual"] / len(acc["rates"])) if direction == "ingress" else "-",
            })

    merged = []
    for direction in ("ingress", "egress"):
        side_ticks = [(ts, t) for (d, ts), t in ticks.items() if d == direction]
        if not side_ticks:
            continue
        rates = [t[0] for _, t in side_ticks]
        # Merged loss: the whole-capture figure for ingress, otherwise the
        # rate weighted combination of the interface figures when every
        # interface measured one at that tick.
        combined = []
        for _, t in side_ticks:
            if t[0] > 0 and all(loss is not None for _, loss in t[1]):
                combined.append(sum(rate * loss for rate, loss in t[1]) / t[0])
        if direction == "ingress" and capture_loss and capture_loss[0] is not None:
            avg_loss, peak_loss = capture_loss
        elif combined:
            avg_loss, peak_loss = sum(combined) / len(combined), max(combined)
        else:
            avg_loss = peak_loss = None
        merged.append({
            "side": direction.capitalize(),
            "interfaces": len([1 for (d, _) in per if d == direction]),
            "avg_rate": f"{sum(rates) / len(rates):,.1f}",
            "peak_rate": f"{max(rates):,.1f}",
            "packets": _fmt_int(sum(a["total"] for (d, _), a in per.items() if d == direction)),
            "avg_loss": _pct(avg_loss),
            "peak_loss": _pct(peak_loss),
        })
    return rows, merged


def build_context(hours: float) -> dict:
    since = time.time() - hours * 3600
    bucket_s = _pick_bucket_seconds(hours)

    conn = db.connect()
    cur = conn.cursor()

    cur.execute(
        "SELECT COUNT(*), COUNT(DISTINCT src_ip), COUNT(DISTINCT dst_ip) FROM logs "
        "WHERE timestamp >= ? AND classification != 'Released'",
        (since,),
    )
    total_records, unique_sources, unique_victims = cur.fetchone()
    total_records = total_records or 0

    cur.execute(
        "SELECT classification, COUNT(*) FROM logs WHERE timestamp >= ? "
        "AND classification != 'Released' GROUP BY classification",
        (since,),
    )
    mix_counts = dict(cur.fetchall())

    cur.execute(
        "SELECT src_ip, COUNT(*) AS n FROM logs WHERE timestamp >= ? "
        "AND classification != 'Released' GROUP BY src_ip ORDER BY n DESC LIMIT ?",
        (since, MAX_LIST_ROWS),
    )
    top_sources_rows = cur.fetchall()

    cur.execute(
        "SELECT dst_ip, COUNT(*) AS n FROM logs WHERE timestamp >= ? AND dst_ip IS NOT NULL "
        "AND classification != 'Released' GROUP BY dst_ip ORDER BY n DESC LIMIT ?",
        (since, MAX_LIST_ROWS),
    )
    top_victims_rows = cur.fetchall()

    # V10: per-source detail for this incident specifically, first/last
    # seen and peak rate within the window, distinct from "Loudest
    # sources" above (record count only, no time bounds). Ranked by peak
    # rate rather than record count, since a source that only sent a
    # handful of records at an extreme rate is more relevant to an
    # operator than one that sent many records at a low rate.
    cur.execute(
        "SELECT src_ip, COUNT(*) AS n, MIN(timestamp), MAX(timestamp), MAX(rate) "
        "FROM logs WHERE timestamp >= ? AND classification != 'Released' "
        "GROUP BY src_ip ORDER BY MAX(rate) DESC LIMIT ?",
        (since, MAX_LIST_ROWS),
    )
    source_detail_rows = cur.fetchall()

    cur.execute(
        "SELECT CAST(timestamp / ? AS INTEGER) AS bucket, classification, COUNT(*), MAX(rate), AVG(entropy) "
        "FROM logs WHERE timestamp >= ? AND classification != 'Released' "
        "GROUP BY bucket, classification ORDER BY bucket",
        (bucket_s, since),
    )
    class_rows = cur.fetchall()

    cur.execute(
        "SELECT CAST(timestamp / ? AS INTEGER) AS bucket, MAX(rate), AVG(entropy) FROM logs "
        "WHERE timestamp >= ? AND classification != 'Released' GROUP BY bucket",
        (bucket_s, since),
    )
    bucket_stats = {r[0]: (r[1] or 0.0, r[2] if r[2] is not None else None) for r in cur.fetchall()}

    cur.execute(
        "SELECT CAST(timestamp / ? AS INTEGER) AS bucket, AVG(mean_r), AVG(sigma_r), "
        "AVG(mean_h), AVG(sigma_h), AVG(k_multiplier) FROM metrics_history "
        "WHERE timestamp >= ? GROUP BY bucket",
        (bucket_s, since),
    )
    threshold_rows = {r[0]: r[1:] for r in cur.fetchall()}

    conn.close()

    bucket_class_counts = {}
    for bucket_idx, classification, n, _max_rate, _avg_entropy in class_rows:
        bucket_class_counts.setdefault(bucket_idx, {}).setdefault(classification, 0)
        bucket_class_counts[bucket_idx][classification] += n

    live = state.last_metrics
    fallback_threshold = (live.get("mean_r", 0.0), live.get("sigma_r", 0.0),
                           live.get("mean_h", 0.0), live.get("sigma_h", 0.0), live.get("k_multiplier", 2.0))

    cols = []
    max_total_per_bucket = 1
    max_peak_rate = 1.0
    lo, hi = (min(bucket_stats), max(bucket_stats)) if bucket_stats else (0, -1)
    for idx in range(lo, hi + 1):
        counts = bucket_class_counts.get(idx, {})
        stacked = {cls: counts.get(cls, 0) for cls in STACK_CLASSES}
        stacked["Rate Limited"] += counts.get("Rate Limited (Flash Crowd)", 0)
        total = sum(stacked.values())
        max_total_per_bucket = max(max_total_per_bucket, total)

        peak_rate, avg_entropy = bucket_stats.get(idx, (0.0, None))
        max_peak_rate = max(max_peak_rate, peak_rate)

        mean_r, sigma_r, mean_h, sigma_h, k = threshold_rows.get(idx, fallback_threshold)
        rate_threshold = _rate_threshold(mean_r, sigma_r, k)
        entropy_threshold = _entropy_threshold(mean_h, sigma_h, k)

        dominant = None
        for cls in SEVERITY_ORDER:
            if counts.get(cls, 0) > 0:
                dominant = cls
                break

        cols.append({
            "idx": idx,
            "start": _bucket_time(idx, bucket_s),
            "total": total,
            "stacked": stacked,
            "peak_rate": peak_rate,
            "avg_entropy": avg_entropy,
            "rate_threshold": rate_threshold,
            "entropy_threshold": entropy_threshold,
            "dominant": dominant,
            "counts": counts,
        })

    axis_total_max = _nice_ceiling(max_total_per_bucket)
    axis_rate_max = _nice_ceiling(max(max_peak_rate, max((c["rate_threshold"] for c in cols), default=1.0)))

    label_every = max(1, len(cols) // 22) if cols else 1
    for i, c in enumerate(cols):
        c["tick"] = _fmt_time(c["start"]) if i % label_every == 0 else ""
        c["h_normal"] = f"{c['stacked']['Normal'] / axis_total_max * 100:.2f}%"
        c["h_flash"] = f"{c['stacked']['Flash Crowd'] / axis_total_max * 100:.2f}%"
        c["h_anomalous"] = f"{c['stacked']['Anomalous'] / axis_total_max * 100:.2f}%"
        c["h_rl"] = f"{c['stacked']['Rate Limited'] / axis_total_max * 100:.2f}%"
        c["h_blocked"] = f"{c['stacked']['Blocked'] / axis_total_max * 100:.2f}%"
        pr = c["peak_rate"]
        c["rate_h"] = f"{(math.log10(pr + 1) / math.log10(axis_rate_max + 1) * 100):.2f}%" if pr > 0 else "0%"
        if c["rate_threshold"] <= 0:
            # No learned baseline yet for this window (still warming up):
            # nothing to compare against, so don't paint it as anomalous.
            c["rate_color"] = COLORS["Normal"]
        else:
            c["rate_color"] = (COLORS["Blocked"] if pr > c["rate_threshold"] * 10 else
                                COLORS["Rate Limited"] if pr > c["rate_threshold"] else COLORS["Normal"])
        if c["avg_entropy"] is None:
            c["entropy_h"] = "0%"
            c["entropy_color"] = COLORS["Normal"]
        else:
            c["entropy_h"] = f"{max(0.0, min(1.0, c['avg_entropy'])) * 100:.2f}%"
            c["entropy_color"] = COLORS["Blocked"] if c["avg_entropy"] < c["entropy_threshold"] else COLORS["Normal"]

    rate_threshold_pct = (f"{(math.log10(cols[-1]['rate_threshold'] + 1) / math.log10(axis_rate_max + 1) * 100):.2f}%"
                           if cols else "0%")
    entropy_threshold_pct = f"{max(0.0, min(1.0, cols[-1]['entropy_threshold'])) * 100:.2f}%" if cols else "0%"
    entropy_threshold_val = cols[-1]["entropy_threshold"] if cols else _entropy_threshold(*fallback_threshold[2:4], fallback_threshold[4])
    rate_threshold_val = cols[-1]["rate_threshold"] if cols else _rate_threshold(*fallback_threshold[0:2], fallback_threshold[4])

    phases = _build_phases(cols, bucket_s)

    classes_mix = []
    for cls in TRAFFIC_CLASSES:
        n = mix_counts.get(cls, 0)
        pct = (n / total_records * 100) if total_records else 0.0
        classes_mix.append({"name": cls, "n": n, "count": _fmt_int(n), "pct": f"{pct:.2f}%",
                             "w": f"{pct:.3f}%", "color": COLORS[cls]})

    max_victim = max((n for _ip, n in top_victims_rows), default=1)
    victims = [{"ip": ip, "n": _fmt_int(n), "w": f"{n / max_victim * 100:.2f}%"} for ip, n in top_victims_rows]

    max_source = max((n for _ip, n in top_sources_rows), default=1)
    sources = [{
        "ip": ip, "n": _fmt_int(n), "w": f"{n / max_source * 100:.2f}%",
        "unattributed": ip in ("0.0.0.0", "::", "Unknown"),
    } for ip, n in top_sources_rows]
    unattributed_source = next((s for s in sources if s["unattributed"]), None)

    blocked_ips = sorted(enforcement.get_blocked_ips(), key=lambda b: -b["remaining_seconds"])
    ratelimited_ips = enforcement.get_ratelimited_ips()
    max_block_hold = max((b["remaining_seconds"] for b in blocked_ips), default=1)
    blocks = [{
        "ip": b["ip"], "left": f"{b['remaining_seconds']}s",
        "w": f"{min(100.0, b['remaining_seconds'] / max_block_hold * 100):.2f}%",
    } for b in blocked_ips[:MAX_LIST_ROWS]]

    # V10: per-source detail table. "currently" describes enforcement
    # state at generation time, not during the window: a source blocked
    # an hour ago and already released again reads as "none" here, same
    # as a source never actioned at all, since neither is still being
    # held right now.
    blocked_ip_set = {b["ip"] for b in blocked_ips}
    ratelimited_ip_set = {r["ip"] for r in ratelimited_ips}
    source_detail = []
    for ip, n, first_seen, last_seen, peak_rate in source_detail_rows:
        if ip in blocked_ip_set:
            status = "Blocked"
        elif ip in ratelimited_ip_set:
            status = "Rate limited"
        else:
            status = "None"
        source_detail.append({
            "ip": ip,
            "n": _fmt_int(n),
            "first_seen": _fmt_time(first_seen),
            "last_seen": _fmt_time(last_seen),
            "peak_rate": f"{peak_rate:.1f}" if peak_rate is not None else "n/a",
            "status": status,
            "unattributed": ip in ("0.0.0.0", "::", "Unknown"),
        })

    # V10: the playbook timeline, distinct from the window-by-window
    # classification chart above. Empty when no playbook fired in this
    # window, which is the common case today since no playbook has been
    # authored on most deployments yet; an empty timeline is not an
    # error, the section just says so.
    timeline = [{
        "when": _fmt_time(fired_at),
        "stage_type": stage_type,
        "target_host": target_host,
        "target_source": target_source or "n/a",
        "playbook_name": playbook_name,
        "detail": detail or "",
    } for fired_at, stage_type, target_source, detail, target_host, playbook_name in db.get_playbook_events_between(since, time.time())]

    peak_rate_overall = max((c["peak_rate"] for c in cols), default=0.0)
    peak_multiple = (peak_rate_overall / rate_threshold_val) if rate_threshold_val > 0 else 0.0

    below_entropy = sum(1 for c in cols if c["avg_entropy"] is not None and c["avg_entropy"] < c["entropy_threshold"])
    below_entropy_pct = (below_entropy / len(cols) * 100) if cols else 0.0

    current_rate = live.get("ewma_rate", 0.0)
    current_entropy = live.get("entropy", 0.0)
    live_rate_threshold = _rate_threshold(live.get("mean_r"), live.get("sigma_r"), live.get("k_multiplier"))
    live_entropy_threshold = _entropy_threshold(live.get("mean_h"), live.get("sigma_h"), live.get("k_multiplier"))

    enforced_total = len(blocked_ips) + len(ratelimited_ips)
    blocked_share = (len(blocked_ips) / enforced_total * 100) if enforced_total else 0.0
    ratelimited_share = 100.0 - blocked_share if enforced_total else 0.0

    window_start = cols[0]["start"] if cols else since
    window_end = cols[-1]["start"] + bucket_s if cols else time.time()
    ingress_iface, egress_iface = config.get_sniffer_interfaces()

    until = time.time()
    system = _system_summary(since, until)
    interface_rows, interface_merged = _interface_rows(since, until, system.get("loss_raw"))

    return {
        "system": system,
        "sample_interval": f"{config.SYSTEM_SAMPLE_INTERVAL_SECS:g}",
        "interface_counts": {m["side"].lower(): m["interfaces"] for m in interface_merged},
        "interface_rows": interface_rows,
        "interface_merged": interface_merged,
        "report_id": f"FLOD-{uuid.uuid4().hex[:12].upper()}",
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "window_label": f"{_fmt_time(window_start)} to {_fmt_time(window_end)} UTC" if cols else "no traffic in the selected window",
        "hours": hours,
        "version": config.VERSION,
        "ingress_iface": ingress_iface or "not configured",
        "egress_iface": egress_iface or "not configured",
        "classifier_state": live.get("latest_classification", "Normal"),
        "total_records": _fmt_int(total_records),
        "unique_sources": unique_sources or 0,
        "unique_victims": unique_victims or 0,
        "blocked_count": len(blocked_ips),
        "ratelimited_count": len(ratelimited_ips),
        "peak_rate": peak_rate_overall,
        "peak_rate_fmt": f"{peak_rate_overall:,.0f}",
        "peak_multiple": peak_multiple,
        "cols": cols,
        "axis_total_ticks": [_fmt_int(axis_total_max), _fmt_int(axis_total_max * 2 / 3), _fmt_int(axis_total_max / 3), "0"],
        "axis_rate_top": f"{axis_rate_max:,.0f}",
        "rate_threshold_val": rate_threshold_val,
        "rate_threshold_pct": rate_threshold_pct,
        "entropy_threshold_val": entropy_threshold_val,
        "entropy_threshold_pct": entropy_threshold_pct,
        "phases": phases,
        "classes_mix": classes_mix,
        "victims": victims,
        "sources": sources,
        "source_detail": source_detail,
        "timeline": timeline,
        "unattributed_source": unattributed_source,
        "blocks": blocks,
        "blocked_ips_total": len(blocked_ips),
        "current_rate": current_rate,
        "current_entropy": current_entropy,
        "live_rate_threshold": live_rate_threshold,
        "live_entropy_threshold": live_entropy_threshold,
        "rate_gauge_pct": f"{min(100.0, current_rate / live_rate_threshold * 100) if live_rate_threshold else 0:.2f}%",
        "entropy_gauge_pct": f"{max(0.0, min(1.0, current_entropy)) * 100:.2f}%",
        "entropy_marker_pct": f"{max(0.0, min(1.0, live_entropy_threshold)) * 100:.2f}%",
        "below_entropy_count": below_entropy,
        "below_entropy_pct": below_entropy_pct,
        "enforced_total": enforced_total,
        "blocked_share_pct": f"{blocked_share:.2f}%",
        "ratelimited_share_pct": f"{ratelimited_share:.2f}%",
    }


def _build_phases(cols, bucket_s):
    runs = []
    for c in cols:
        if c["dominant"] is None:
            runs.append(None)
            continue
        if runs and runs[-1] is not None and runs[-1]["dominant"] == c["dominant"]:
            runs[-1]["cols"].append(c)
        else:
            runs.append({"dominant": c["dominant"], "cols": [c]})
    runs = [r for r in runs if r is not None]

    if not runs:
        return []

    # Prefer showing the more severe phases even if short-lived: a two-minute
    # attack spike matters more to a reader than an hour of quiet traffic.
    # Longest run first only breaks ties within the same severity.
    def _priority(run):
        return (SEVERITY_ORDER.index(run["dominant"]), -len(run["cols"]))

    runs.sort(key=_priority)
    kept = runs[:MAX_PHASES]
    kept.sort(key=lambda r: r["cols"][0]["start"])

    phases = []
    for r in kept:
        rows = r["cols"]
        start, end = rows[0]["start"], rows[-1]["start"] + bucket_s
        total_records = sum(c["total"] for c in rows)
        peak = max(c["peak_rate"] for c in rows)
        entropies = [c["avg_entropy"] for c in rows if c["avg_entropy"] is not None]
        avg_entropy = sum(entropies) / len(entropies) if entropies else None
        phases.append({
            "time": f"{_fmt_time(start)}–{_fmt_time(end)}",
            "title": r["dominant"],
            "color": COLORS[r["dominant"]],
            "body": _phase_body(total_records, len(rows), peak, avg_entropy),
        })
    return phases


def _phase_body(total_records, n_buckets, peak, avg_entropy):
    avg_per_bucket = total_records / n_buckets if n_buckets else 0
    parts = [f"About {avg_per_bucket:.0f} records logged per window."]
    if peak > 0:
        parts.append(f"Highest single rate seen was {peak:,.1f} pps.")
    if avg_entropy is not None:
        parts.append(f"Average source spread (entropy) was {avg_entropy:.2f} bits.")
    return " ".join(parts)
