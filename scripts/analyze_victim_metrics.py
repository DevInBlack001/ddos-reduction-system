#!/usr/bin/env python3
"""Reports what every device and client saw during a scripts/benchmark_live.sh
session, phase by phase, and compares the unprotected control run with each
protected run.

Inputs per run directory (all written by benchmark_live.sh):
  phase_boundaries.tsv   phase start times on the gateway's clock (UTC)
  run_info.txt           protected=0|1, interface names, probe clock offset
  clock_offsets.tsv      each host's clock offset from the gateway
  hosts/<label>.csv      cumulative host counters (benchmark_host_sampler.sh)
  hosts/<label>.csv.net  cumulative per interface counters
  client_probe.csv       one row per client request (benchmark_client_probe.sh)
  probe_rtt.csv          ICMP round trip times through the gateway

Every figure is a per phase aggregate of per sample rates. The degradation
thresholds used for the verdict are starting points, not proven values.

Usage:
  python3 scripts/analyze_victim_metrics.py <session-dir-or-run-dir>
"""
import argparse
import calendar
import csv
import json
import os
import sys
import time

DEFAULT_AVAILABILITY_DROP_PTS = 5.0
DEFAULT_LATENCY_FACTOR = 2.0
DEFAULT_CPU_BUSY_PCT = 80.0
MIN_PHASE_SECS = 10
SETTLE_SECS = 3
SKIP_PHASES = {"session_start", "session_end", "warmup"}
HOST_ORDER = ["gateway", "victim"]


def parse_utc(text):
    text = text.strip()
    return calendar.timegm(time.strptime(text.split(".")[0], "%Y-%m-%d %H:%M:%S")) + (
        float("0." + text.split(".")[1]) if "." in text else 0.0
    )


def percentile(values, pct):
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    pos = (len(ordered) - 1) * pct / 100.0
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


def mean(values):
    return sum(values) / len(values) if values else None


def to_float(text):
    try:
        return float(text)
    except (TypeError, ValueError):
        return None


def read_csv_rows(path):
    if not os.path.exists(path):
        return []
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def read_kv(path):
    out = {}
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                if "=" in line:
                    k, v = line.rstrip("\n").split("=", 1)
                    out[k] = v
    return out


def read_phases(run_dir):
    rows = []
    with open(os.path.join(run_dir, "phase_boundaries.tsv")) as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 2 and parts[0]:
                rows.append((parts[0], parse_utc(parts[1])))
    rows.sort(key=lambda r: r[1])
    phases = []
    for i, (name, start) in enumerate(rows):
        if name in SKIP_PHASES or i + 1 >= len(rows):
            continue
        end = rows[i + 1][1]
        if end - start >= MIN_PHASE_SECS:
            phases.append({"name": name, "start": start, "end": end})
    return phases


def read_offsets(run_dir):
    offsets = {}
    path = os.path.join(run_dir, "clock_offsets.tsv")
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) == 2:
                    offsets[parts[0]] = to_float(parts[1]) or 0.0
    return offsets


def in_phase(t, phase):
    return phase["start"] + SETTLE_SECS <= t < phase["end"]


def counter_rates(rows, offset, fields):
    """Per sample rates of cumulative counters: list of (gateway time, dt, {field: delta/dt})."""
    out = []
    prev = None
    for row in rows:
        epoch = to_float(row.get("epoch"))
        up = to_float(row.get("uptime"))
        if epoch is None or up is None:
            continue
        if prev is not None:
            dt = up - prev["up"]
            if dt > 0:
                rates = {}
                for field in fields:
                    a, b = to_float(prev["row"].get(field)), to_float(row.get(field))
                    if a is not None and b is not None and b >= a:
                        rates[field] = (b - a) / dt
                out.append((epoch - offset, dt, rates, row))
        prev = {"up": up, "row": row}
    return out


CPU_FIELDS = ["cpu_user", "cpu_nice", "cpu_system", "cpu_idle", "cpu_iowait", "cpu_irq", "cpu_softirq", "cpu_steal"]
RATE_FIELDS = CPU_FIELDS + [
    "ctxt", "tcp_PassiveOpens", "tcp_ActiveOpens", "tcp_AttemptFails", "tcp_EstabResets", "tcp_InSegs", "tcp_OutSegs",
    "tcp_RetransSegs", "tcp_InErrs", "tcp_OutRsts", "udp_InDatagrams", "udp_NoPorts", "udp_InErrors", "udp_OutDatagrams",
    "udp_RcvbufErrors", "icmp_InMsgs", "icmp_OutMsgs", "ip_InReceives", "ip_InDiscards", "ip_InDelivers",
    "ip_OutRequests", "ip_ForwDatagrams", "ip_OutDiscards", "ext_ListenOverflows", "ext_ListenDrops",
    "ext_SyncookiesSent", "ext_SyncookiesRecv", "ext_SyncookiesFailed", "ext_TCPTimeouts", "ext_TCPReqQFullDrop",
    "ext_TCPBacklogDrop", "ext_TCPSynRetrans",
]


def host_phase_metrics(rows, offset, phase):
    samples = [s for s in counter_rates(rows, offset, RATE_FIELDS) if in_phase(s[0], phase)]
    if not samples:
        return None
    m = {"samples": len(samples)}

    def avg(field):
        vals = [s[2][field] for s in samples if field in s[2]]
        return mean(vals)

    busy, user, system, softirq, steal, iowait = [], [], [], [], [], []
    for _, _, r, _ in samples:
        total = sum(r.get(f, 0.0) for f in CPU_FIELDS)
        if total <= 0:
            continue
        idle = r.get("cpu_idle", 0.0) + r.get("cpu_iowait", 0.0)
        busy.append(100.0 * (total - idle) / total)
        user.append(100.0 * (r.get("cpu_user", 0.0) + r.get("cpu_nice", 0.0)) / total)
        system.append(100.0 * r.get("cpu_system", 0.0) / total)
        softirq.append(100.0 * (r.get("cpu_softirq", 0.0) + r.get("cpu_irq", 0.0)) / total)
        steal.append(100.0 * r.get("cpu_steal", 0.0) / total)
        iowait.append(100.0 * r.get("cpu_iowait", 0.0) / total)
    m["cpu_busy_pct"] = mean(busy)
    m["cpu_busy_max_pct"] = max(busy) if busy else None
    m["cpu_user_pct"] = mean(user)
    m["cpu_system_pct"] = mean(system)
    m["cpu_softirq_pct"] = mean(softirq)
    m["cpu_steal_pct"] = mean(steal)
    m["cpu_iowait_pct"] = mean(iowait)
    m["ctxt_per_s"] = avg("ctxt")
    load = [to_float(s[3].get("load1")) for s in samples]
    load = [v for v in load if v is not None]
    m["load1_avg"] = mean(load)
    m["load1_max"] = max(load) if load else None
    avail = [(to_float(s[3].get("mem_avail_kb")), to_float(s[3].get("mem_total_kb"))) for s in samples]
    used = [100.0 * (1 - a / t) for a, t in avail if a is not None and t]
    m["mem_used_pct"] = mean(used)
    m["mem_used_max_pct"] = max(used) if used else None
    for out_name, field in [
        ("tcp_new_conn_per_s", "tcp_PassiveOpens"), ("tcp_active_open_per_s", "tcp_ActiveOpens"),
        ("tcp_attempt_fails_per_s", "tcp_AttemptFails"), ("tcp_resets_per_s", "tcp_EstabResets"),
        ("tcp_in_segs_per_s", "tcp_InSegs"), ("tcp_out_segs_per_s", "tcp_OutSegs"),
        ("tcp_retrans_per_s", "tcp_RetransSegs"), ("tcp_in_errs_per_s", "tcp_InErrs"), ("tcp_out_rsts_per_s", "tcp_OutRsts"),
        ("udp_in_per_s", "udp_InDatagrams"), ("udp_noports_per_s", "udp_NoPorts"), ("udp_in_errors_per_s", "udp_InErrors"),
        ("udp_rcvbuf_errors_per_s", "udp_RcvbufErrors"), ("icmp_in_per_s", "icmp_InMsgs"), ("icmp_out_per_s", "icmp_OutMsgs"),
        ("ip_in_per_s", "ip_InReceives"), ("ip_in_discards_per_s", "ip_InDiscards"), ("ip_delivered_per_s", "ip_InDelivers"),
        ("ip_out_per_s", "ip_OutRequests"), ("ip_forwarded_per_s", "ip_ForwDatagrams"), ("ip_out_discards_per_s", "ip_OutDiscards"),
        ("listen_overflows_per_s", "ext_ListenOverflows"), ("listen_drops_per_s", "ext_ListenDrops"),
        ("syncookies_sent_per_s", "ext_SyncookiesSent"), ("syncookies_failed_per_s", "ext_SyncookiesFailed"),
        ("tcp_timeouts_per_s", "ext_TCPTimeouts"), ("reqq_full_drops_per_s", "ext_TCPReqQFullDrop"),
        ("backlog_drops_per_s", "ext_TCPBacklogDrop"), ("syn_retrans_per_s", "ext_TCPSynRetrans"),
    ]:
        m[out_name] = avg(field)
    out_segs, retrans = m.get("tcp_out_segs_per_s"), m.get("tcp_retrans_per_s")
    m["tcp_retrans_pct"] = 100.0 * retrans / out_segs if out_segs and retrans is not None else None
    for out_name, col in [("tcp_established_avg", "tcp_CurrEstab"), ("sock_tcp_inuse_avg", "sock_tcp_inuse"),
                          ("sock_tcp_tw_avg", "sock_tcp_tw"), ("sock_tcp_orphan_avg", "sock_tcp_orphan")]:
        vals = [to_float(s[3].get(col)) for s in samples]
        vals = [v for v in vals if v is not None]
        m[out_name] = mean(vals)
        m[out_name.replace("_avg", "_max")] = max(vals) if vals else None
    ct = [to_float(s[3].get("ct_count")) for s in samples]
    ct = [v for v in ct if v is not None]
    ct_max = to_float(samples[-1][3].get("ct_max"))
    m["conntrack_max_entries"] = max(ct) if ct else None
    m["conntrack_pct_of_limit"] = 100.0 * max(ct) / ct_max if ct and ct_max else None
    return m


NET_FIELDS = ["rx_bytes", "rx_packets", "rx_errs", "rx_drop", "tx_bytes", "tx_packets", "tx_errs", "tx_drop"]


def net_phase_metrics(net_rows, offset, phase):
    by_iface = {}
    for row in net_rows:
        by_iface.setdefault(row["iface"], []).append(row)
    out = {}
    for iface, rows in by_iface.items():
        samples = [s for s in counter_rates(rows, offset, NET_FIELDS) if in_phase(s[0], phase)]
        if not samples:
            continue

        def avg(field):
            return mean([s[2][field] for s in samples if field in s[2]])

        rx_b, tx_b = avg("rx_bytes"), avg("tx_bytes")
        rx_peak = max([s[2].get("rx_bytes", 0.0) for s in samples])
        tx_peak = max([s[2].get("tx_bytes", 0.0) for s in samples])
        out[iface] = {
            "rx_mbps": rx_b * 8 / 1e6 if rx_b is not None else None,
            "tx_mbps": tx_b * 8 / 1e6 if tx_b is not None else None,
            "rx_peak_mbps": rx_peak * 8 / 1e6,
            "tx_peak_mbps": tx_peak * 8 / 1e6,
            "rx_pps": avg("rx_packets"),
            "tx_pps": avg("tx_packets"),
            "rx_errs_per_s": avg("rx_errs"),
            "rx_drop_per_s": avg("rx_drop"),
            "tx_errs_per_s": avg("tx_errs"),
            "tx_drop_per_s": avg("tx_drop"),
            "avg_rx_packet_bytes": rx_b / avg("rx_packets") if rx_b and avg("rx_packets") else None,
        }
    return out


def client_phase_metrics(rows, offset, phase, url_index):
    sel = []
    for row in rows:
        t = to_float(row.get("epoch"))
        if t is None or int(to_float(row.get("url_index")) or 0) != url_index:
            continue
        if in_phase(t - offset, phase):
            sel.append(row)
    if not sel:
        return None
    ok, timeouts, refused, other, totals, connects, ttfbs, speeds, sizes = 0, 0, 0, 0, [], [], [], [], []
    server_errors = 0
    for row in sel:
        rc = int(to_float(row.get("curl_rc")) or 0)
        code = int(to_float(row.get("http_code")) or 0)
        if rc == 0 and code > 0:
            if code >= 500:
                server_errors += 1
            else:
                ok += 1
                for lst, col in [(totals, "total_s"), (connects, "connect_s"), (ttfbs, "ttfb_s")]:
                    v = to_float(row.get(col))
                    if v is not None:
                        lst.append(v * 1000.0)
                sp, sz = to_float(row.get("speed_bps")), to_float(row.get("bytes"))
                if sp is not None:
                    speeds.append(sp * 8 / 1e6)
                if sz is not None:
                    sizes.append(sz)
        elif rc == 28:
            timeouts += 1
        elif rc == 7:
            refused += 1
        else:
            other += 1
    n = len(sel)
    span = max(phase["end"] - phase["start"] - SETTLE_SECS, 1.0)
    return {
        "requests": n,
        "requests_per_s": n / span,
        "success_pct": 100.0 * ok / n,
        "timeout_pct": 100.0 * timeouts / n,
        "refused_pct": 100.0 * refused / n,
        "server_error_pct": 100.0 * server_errors / n,
        "other_failure_pct": 100.0 * other / n,
        "latency_ms_p50": percentile(totals, 50), "latency_ms_p95": percentile(totals, 95),
        "latency_ms_p99": percentile(totals, 99), "latency_ms_max": max(totals) if totals else None,
        "connect_ms_p50": percentile(connects, 50), "connect_ms_p95": percentile(connects, 95),
        "ttfb_ms_p50": percentile(ttfbs, 50), "ttfb_ms_p95": percentile(ttfbs, 95),
        "goodput_mbps_avg": mean(speeds),
        "goodput_mbps_p05": percentile(speeds, 5),
        "bytes_per_response": mean(sizes),
    }


def icmp_phase_metrics(rows, offset, phase):
    sel = []
    for row in rows:
        t = to_float(row.get("epoch"))
        if t is not None and in_phase(t - offset, phase):
            sel.append(to_float(row.get("rtt_ms")))
    if not sel:
        return None
    rtts = [v for v in sel if v is not None]
    jitter = [abs(b - a) for a, b in zip(rtts, rtts[1:])]
    return {
        "probes": len(sel), "loss_pct": 100.0 * (len(sel) - len(rtts)) / len(sel),
        "rtt_ms_p50": percentile(rtts, 50), "rtt_ms_p95": percentile(rtts, 95),
        "rtt_ms_p99": percentile(rtts, 99), "rtt_ms_max": max(rtts) if rtts else None,
        "jitter_ms": mean(jitter),
    }


def load_run(run_dir):
    info = read_kv(os.path.join(run_dir, "run_info.txt"))
    protected = info.get("protected", "1") != "0"
    offsets = read_offsets(run_dir)
    phases = read_phases(run_dir)
    hosts = {}
    host_dir = os.path.join(run_dir, "hosts")
    if os.path.isdir(host_dir):
        for fname in sorted(os.listdir(host_dir)):
            if fname.endswith(".csv"):
                label = fname[:-4]
                hosts[label] = {
                    "rows": read_csv_rows(os.path.join(host_dir, fname)),
                    "net": read_csv_rows(os.path.join(host_dir, fname + ".net")),
                }
    client_rows = read_csv_rows(os.path.join(run_dir, "client_probe.csv"))
    urls = []
    urls_path = os.path.join(run_dir, "client_probe_urls.txt")
    if os.path.exists(urls_path):
        with open(urls_path) as f:
            urls = [line.strip() for line in f if line.strip()]
    icmp_rows = read_csv_rows(os.path.join(run_dir, "probe_rtt.csv"))
    icmp_offset = to_float(info.get("probe_clock_offset_secs")) or 0.0
    client_offset = offsets.get("client_probe", 0.0)

    result = {"run_dir": run_dir, "name": os.path.basename(run_dir.rstrip("/")), "protected": protected,
              "mode": info.get("mode", ""), "urls": urls, "phases": []}
    for phase in phases:
        entry = {"phase": phase["name"], "start": phase["start"], "end": phase["end"], "hosts": {}, "network": {},
                 "client": {}, "icmp": icmp_phase_metrics(icmp_rows, icmp_offset, phase)}
        for label, data in hosts.items():
            off = offsets.get(label, 0.0)
            hm = host_phase_metrics(data["rows"], off, phase)
            if hm:
                entry["hosts"][label] = hm
            nm = net_phase_metrics(data["net"], off, phase)
            if nm:
                entry["network"][label] = nm
        for i, url in enumerate(urls or ([""] if client_rows else [])):
            cm = client_phase_metrics(client_rows, client_offset, phase, i)
            if cm:
                entry["client"][url or f"url{i}"] = cm
        result["phases"].append(entry)
    return result


def find_runs(directory):
    if os.path.exists(os.path.join(directory, "phase_boundaries.tsv")):
        return [directory]
    runs = []
    for entry in sorted(os.listdir(directory)):
        sub = os.path.join(directory, entry)
        if os.path.isdir(sub) and os.path.exists(os.path.join(sub, "phase_boundaries.tsv")):
            runs.append(sub)
    return runs


def fmt(value, digits=1, suffix=""):
    if value is None:
        return "n/a"
    if abs(value) >= 1000 and digits > 0:
        return f"{value:,.0f}{suffix}"
    return f"{value:.{digits}f}{suffix}"


def ordered_hosts(labels):
    first = [h for h in HOST_ORDER if h in labels]
    return first + sorted(h for h in labels if h not in HOST_ORDER)


def print_table(header, rows):
    widths = [max(len(str(r[i])) for r in [header] + rows) for i in range(len(header))]
    print("  " + "  ".join(str(h).ljust(widths[i]) for i, h in enumerate(header)))
    for r in rows:
        print("  " + "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(r)))


HOST_ROWS = [
    ("CPU busy % (avg / max)", lambda m: f"{fmt(m.get('cpu_busy_pct'))} / {fmt(m.get('cpu_busy_max_pct'))}"),
    ("CPU user / system / softirq %", lambda m: f"{fmt(m.get('cpu_user_pct'))} / {fmt(m.get('cpu_system_pct'))} / {fmt(m.get('cpu_softirq_pct'))}"),
    ("CPU iowait / steal %", lambda m: f"{fmt(m.get('cpu_iowait_pct'))} / {fmt(m.get('cpu_steal_pct'))}"),
    ("Load 1 min (avg / max)", lambda m: f"{fmt(m.get('load1_avg'), 2)} / {fmt(m.get('load1_max'), 2)}"),
    ("Memory used % (avg / max)", lambda m: f"{fmt(m.get('mem_used_pct'))} / {fmt(m.get('mem_used_max_pct'))}"),
    ("Context switches /s", lambda m: fmt(m.get("ctxt_per_s"), 0)),
    ("TCP new connections /s (accepted)", lambda m: fmt(m.get("tcp_new_conn_per_s"))),
    ("TCP segments in / out /s", lambda m: f"{fmt(m.get('tcp_in_segs_per_s'), 0)} / {fmt(m.get('tcp_out_segs_per_s'), 0)}"),
    ("TCP retransmits /s (% of sent)", lambda m: f"{fmt(m.get('tcp_retrans_per_s'))} ({fmt(m.get('tcp_retrans_pct'), 2)}%)"),
    ("TCP failed attempts / resets /s", lambda m: f"{fmt(m.get('tcp_attempt_fails_per_s'))} / {fmt(m.get('tcp_resets_per_s'))}"),
    ("TCP established (avg / max)", lambda m: f"{fmt(m.get('tcp_established_avg'), 0)} / {fmt(m.get('tcp_established_max'), 0)}"),
    ("Listen queue overflows / drops /s", lambda m: f"{fmt(m.get('listen_overflows_per_s'))} / {fmt(m.get('listen_drops_per_s'))}"),
    ("SYN cookies sent / failed /s", lambda m: f"{fmt(m.get('syncookies_sent_per_s'))} / {fmt(m.get('syncookies_failed_per_s'))}"),
    ("Request queue full drops /s", lambda m: fmt(m.get("reqq_full_drops_per_s"))),
    ("Sockets in use / TIME_WAIT (max)", lambda m: f"{fmt(m.get('sock_tcp_inuse_max'), 0)} / {fmt(m.get('sock_tcp_tw_max'), 0)}"),
    ("UDP in /s (no port / errors /s)", lambda m: f"{fmt(m.get('udp_in_per_s'), 0)} ({fmt(m.get('udp_noports_per_s'))} / {fmt(m.get('udp_in_errors_per_s'))})"),
    ("ICMP in / out /s", lambda m: f"{fmt(m.get('icmp_in_per_s'))} / {fmt(m.get('icmp_out_per_s'))}"),
    ("IP in / delivered / forwarded /s", lambda m: f"{fmt(m.get('ip_in_per_s'), 0)} / {fmt(m.get('ip_delivered_per_s'), 0)} / {fmt(m.get('ip_forwarded_per_s'), 0)}"),
    ("IP discards in / out /s", lambda m: f"{fmt(m.get('ip_in_discards_per_s'))} / {fmt(m.get('ip_out_discards_per_s'))}"),
    ("Conntrack entries (max, % of limit)", lambda m: f"{fmt(m.get('conntrack_max_entries'), 0)} ({fmt(m.get('conntrack_pct_of_limit'))}%)"),
]


def print_run(run):
    kind = "UNPROTECTED (control, no detection or enforcement)" if not run["protected"] else f"PROTECTED ({run['mode'] or 'sensor on'})"
    print(f"=== {run['name']}: {kind} ===\n")
    for ph in run["phases"]:
        dur = ph["end"] - ph["start"]
        print(f"--- Phase {ph['phase']} ({dur:.0f}s) ---")
        if ph["client"]:
            print(" Client view (requests from the client host through the lab):")
            header = ["URL", "req/s", "ok %", "timeout %", "refused %", "5xx %", "p50 ms", "p95 ms", "p99 ms", "max ms", "connect p95", "ttfb p95", "goodput Mbps"]
            rows = []
            for url, c in ph["client"].items():
                rows.append([url, fmt(c["requests_per_s"]), fmt(c["success_pct"]), fmt(c["timeout_pct"]), fmt(c["refused_pct"]),
                             fmt(c["server_error_pct"]), fmt(c["latency_ms_p50"]), fmt(c["latency_ms_p95"]), fmt(c["latency_ms_p99"]),
                             fmt(c["latency_ms_max"]), fmt(c["connect_ms_p95"]), fmt(c["ttfb_ms_p95"]), fmt(c["goodput_mbps_avg"])])
            print_table(header, rows)
        if ph["icmp"]:
            i = ph["icmp"]
            print(f" ICMP through the gateway: loss {fmt(i['loss_pct'])}%, RTT p50/p95/p99/max {fmt(i['rtt_ms_p50'], 2)}/{fmt(i['rtt_ms_p95'], 2)}/{fmt(i['rtt_ms_p99'], 2)}/{fmt(i['rtt_ms_max'], 2)} ms, jitter {fmt(i['jitter_ms'], 2)} ms")
        for label in ordered_hosts(set(ph["hosts"]) | set(ph["network"])):
            print(f" Host {label}:")
            nm = ph["network"].get(label, {})
            if nm:
                header = ["iface", "rx Mbps", "tx Mbps", "rx peak", "tx peak", "rx pps", "tx pps", "rx drop/s", "rx err/s", "tx drop/s", "avg rx pkt B"]
                rows = [[i, fmt(v["rx_mbps"], 2), fmt(v["tx_mbps"], 2), fmt(v["rx_peak_mbps"], 2), fmt(v["tx_peak_mbps"], 2),
                         fmt(v["rx_pps"], 0), fmt(v["tx_pps"], 0), fmt(v["rx_drop_per_s"]), fmt(v["rx_errs_per_s"]),
                         fmt(v["tx_drop_per_s"]), fmt(v["avg_rx_packet_bytes"], 0)] for i, v in sorted(nm.items())]
                print_table(header, rows)
            hm = ph["hosts"].get(label)
            if hm:
                for name, getter in HOST_ROWS:
                    print(f"    {name.ljust(38)} {getter(hm)}")
        print()


def attack_phase(name):
    return "attack" in name


def baseline_normal(run):
    for ph in run["phases"]:
        if ph["phase"] == "normal":
            return ph
    return None


def first_client(ph):
    if not ph or not ph["client"]:
        return None
    return next(iter(ph["client"].values()))


def degradation(base, now, args):
    """Reasons a phase counts as degraded relative to the same run's Normal phase."""
    reasons = []
    cb, cn = first_client(base), first_client(now)
    if cb and cn:
        drop = cb["success_pct"] - cn["success_pct"]
        if drop >= args.availability_drop:
            reasons.append(f"availability fell {drop:.1f} points ({cb['success_pct']:.1f}% to {cn['success_pct']:.1f}%)")
        if cb["latency_ms_p95"] and cn["latency_ms_p95"] and cn["latency_ms_p95"] >= args.latency_factor * cb["latency_ms_p95"]:
            reasons.append(f"p95 latency rose {cn['latency_ms_p95'] / cb['latency_ms_p95']:.1f}x ({cb['latency_ms_p95']:.1f} to {cn['latency_ms_p95']:.1f} ms)")
    victim_now = now["hosts"].get("victim") if now else None
    if victim_now and victim_now.get("cpu_busy_pct") is not None and victim_now["cpu_busy_pct"] >= args.cpu_busy:
        reasons.append(f"victim CPU busy {victim_now['cpu_busy_pct']:.0f}%")
    if victim_now and (victim_now.get("listen_drops_per_s") or 0) > 0.5:
        reasons.append(f"victim dropped {victim_now['listen_drops_per_s']:.1f} connections/s at its listen queue")
    return reasons


def print_comparison(unprotected, protected_runs, args):
    print("=== Unprotected control versus protected runs ===\n")
    print("Thresholds for 'degraded' (starting points, not proven values): availability drop >= "
          f"{args.availability_drop} points, p95 latency >= {args.latency_factor}x the run's own Normal phase, "
          f"victim CPU busy >= {args.cpu_busy}%, or listen queue drops.\n")
    by_name = {ph["phase"]: ph for ph in unprotected["phases"]}
    for prot in protected_runs:
        print(f"--- {unprotected['name']} versus {prot['name']} ---")
        header = ["phase", "ok % unprot", "ok % prot", "p95 ms unprot", "p95 ms prot", "goodput Mbps unprot", "goodput Mbps prot",
                  "victim CPU % unprot", "victim CPU % prot", "victim rx pps unprot", "victim rx pps prot"]
        rows = []
        for ph in prot["phases"]:
            u = by_name.get(ph["phase"])
            if not u:
                continue
            cu, cp = first_client(u), first_client(ph)
            vu, vp = u["hosts"].get("victim", {}), ph["hosts"].get("victim", {})

            def victim_rx(p):
                nets = p["network"].get("victim", {})
                return sum(v["rx_pps"] or 0 for v in nets.values()) if nets else None
            rows.append([ph["phase"], fmt(cu["success_pct"]) if cu else "n/a", fmt(cp["success_pct"]) if cp else "n/a",
                         fmt(cu["latency_ms_p95"]) if cu else "n/a", fmt(cp["latency_ms_p95"]) if cp else "n/a",
                         fmt(cu["goodput_mbps_avg"], 2) if cu else "n/a", fmt(cp["goodput_mbps_avg"], 2) if cp else "n/a",
                         fmt(vu.get("cpu_busy_pct")), fmt(vp.get("cpu_busy_pct")), fmt(victim_rx(u), 0), fmt(victim_rx(ph), 0)])
        if rows:
            print_table(header, rows)
        print()

    print("=== Verdict: does the attack hurt an unprotected victim, and does the gateway prevent it? ===\n")
    base_u = baseline_normal(unprotected)
    if not base_u:
        print("  No Normal phase in the unprotected run, so there is no baseline to judge degradation against.\n")
        return
    attacks = [ph for ph in unprotected["phases"] if attack_phase(ph["phase"])]
    if not attacks:
        print("  The unprotected run has no attack phases.\n")
        return
    hurt = 0
    for ph in attacks:
        reasons = degradation(base_u, ph, args)
        hurt += 1 if reasons else 0
        line = f"  {ph['phase']}: unprotected victim " + ("DEGRADED, " + "; ".join(reasons) if reasons else "not degraded by the thresholds")
        print(line)
        for prot in protected_runs:
            pp = next((p for p in prot["phases"] if p["phase"] == ph["phase"]), None)
            base_p = baseline_normal(prot)
            if pp and base_p:
                pr = degradation(base_p, pp, args)
                print(f"      protected ({prot['name']}): " + ("DEGRADED, " + "; ".join(pr) if pr else "not degraded by the thresholds"))
    print()
    if hurt == 0:
        print("  No attack phase degraded the unprotected victim. The attack is too weak to show what the gateway prevents,")
        print("  so a lower protected figure proves nothing yet. Raise the attack rate or the number of attack sources and rerun.\n")
    else:
        print(f"  {hurt} of {len(attacks)} attack phases degraded the unprotected victim. Phases where a protected run is not degraded")
        print("  are cases the gateway kept the victim healthy while the control run was not.\n")


def main():
    parser = argparse.ArgumentParser(description="Victim, client and host metrics for a benchmark_live.sh session.")
    parser.add_argument("directory")
    parser.add_argument("--availability-drop", type=float, default=DEFAULT_AVAILABILITY_DROP_PTS,
                        help=f"points of success rate lost that count as degraded (default {DEFAULT_AVAILABILITY_DROP_PTS}, a starting point)")
    parser.add_argument("--latency-factor", type=float, default=DEFAULT_LATENCY_FACTOR,
                        help=f"p95 latency multiple that counts as degraded (default {DEFAULT_LATENCY_FACTOR}, a starting point)")
    parser.add_argument("--cpu-busy", type=float, default=DEFAULT_CPU_BUSY_PCT,
                        help=f"victim CPU busy percent that counts as degraded (default {DEFAULT_CPU_BUSY_PCT}, a starting point)")
    args = parser.parse_args()

    run_dirs = find_runs(args.directory)
    if not run_dirs:
        sys.exit(f"[-] No run directories with phase_boundaries.tsv under {args.directory}")
    runs = [load_run(d) for d in run_dirs]
    print("=== FLOD Victim, Client and Host Metrics ===\n")
    for run in runs:
        print_run(run)
    unprotected = [r for r in runs if not r["protected"]]
    protected = [r for r in runs if r["protected"]]
    if unprotected and protected:
        print_comparison(unprotected[0], protected, args)
    elif unprotected:
        print("Only an unprotected run is present, so there is nothing to compare it against yet.\n")
    out = os.path.join(args.directory, "victim_results.json") if args.directory not in run_dirs else None
    if out:
        with open(out, "w") as f:
            json.dump(runs, f, indent=2, default=str)


if __name__ == "__main__":
    main()
