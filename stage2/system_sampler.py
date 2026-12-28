"""
system_sampler.py: records host and process load, packet rates and receive
loss on a fixed interval, so the incident report can cover a time window.

Everything is read from /proc and from state Stage 2 already holds. No
subprocess runs, and a value that cannot be read is stored as NULL.
"""

import logging
import os
import time

import config
import db
import state

# Resident set size is read in pages; /proc reports clock ticks for CPU time.
_PAGE_BYTES = os.sysconf("SC_PAGE_SIZE")
_CLOCK_TICKS = os.sysconf("SC_CLK_TCK")
MAX_PROC_ENTRIES = 5000
SENSOR_NAME = "ddos_stage1"


def _read(path, limit=65536):
    with open(path, "rb") as handle:
        return handle.read(limit).decode("ascii", errors="replace")


def read_cpu_times():
    """(busy, total) jiffies across all CPUs, or None."""
    try:
        fields = [int(x) for x in _read("/proc/stat").split("\n", 1)[0].split()[1:]]
    except (OSError, ValueError):
        return None
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    total = sum(fields[:8])
    return total - idle, total


def read_memory_pct():
    try:
        info = {}
        for line in _read("/proc/meminfo").splitlines():
            key, _, rest = line.partition(":")
            info[key] = int(rest.split()[0])
        return 100.0 * (1.0 - info["MemAvailable"] / info["MemTotal"])
    except (OSError, ValueError, KeyError, IndexError, ZeroDivisionError):
        return None


def read_load1():
    try:
        return float(_read("/proc/loadavg").split()[0])
    except (OSError, ValueError, IndexError):
        return None


def read_process(pid):
    """(cpu jiffies, rss in MB) for a process, or None."""
    try:
        stat = _read(f"/proc/{int(pid)}/stat")
        fields = stat[stat.rindex(")") + 2:].split()
        cpu = int(fields[11]) + int(fields[12])
        rss = int(fields[21]) * _PAGE_BYTES / (1024.0 * 1024.0)
        return cpu, rss
    except (OSError, ValueError, IndexError):
        return None


def find_sensor_pid():
    """The pid of the running sensor, found by process name in /proc."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    for count, entry in enumerate(entries):
        if count >= MAX_PROC_ENTRIES:
            break
        if not entry.isdigit():
            continue
        try:
            if _read(f"/proc/{entry}/comm", 64).strip() == SENSOR_NAME:
                return int(entry)
        except OSError:
            continue
    return None


class Sampler:
    """Keeps the previous reading so CPU use is a rate between two ticks."""

    def __init__(self):
        self._cpu = None
        self._procs = {}

    def _process_pct(self, key, pid, now):
        reading = read_process(pid) if pid else None
        if reading is None:
            self._procs.pop(key, None)
            return None, None
        cpu, rss = reading
        previous = self._procs.get(key)
        self._procs[key] = (pid, cpu, now)
        if previous is None or previous[0] != pid or now <= previous[2]:
            return None, rss
        pct = 100.0 * (cpu - previous[1]) / _CLOCK_TICKS / (now - previous[2])
        return max(pct, 0.0), rss

    def sample(self, now=None):
        now = time.time() if now is None else now
        out = {"mem_pct": read_memory_pct(), "load1": read_load1()}

        times = read_cpu_times()
        if times and self._cpu and times[1] > self._cpu[1]:
            out["cpu_pct"] = 100.0 * (times[0] - self._cpu[0]) / (times[1] - self._cpu[1])
        self._cpu = times

        out["stage1_cpu_pct"], out["stage1_rss_mb"] = self._process_pct("s1", find_sensor_pid(), now)
        out["stage2_cpu_pct"], out["stage2_rss_mb"] = self._process_pct("s2", os.getpid(), now)

        import interface_readings
        snap = interface_readings.snapshot(now)
        if not snap["stale"]:
            out["ingress_pps"] = snap["merged"]["ingress"]["rate"]
            out["egress_pps"] = snap["merged"]["egress"]["rate"]
        loss = state.last_metrics.get("loss_ratio")
        if isinstance(loss, (int, float)) and loss >= 0:
            out["loss_ratio"] = float(loss)

        import ipc_receiver
        p95 = ipc_receiver.latency_stats.last_p95
        out["handoff_p95_ms"] = p95.get("handoff")
        out["inference_p95_ms"] = p95.get("inference")
        out["window_to_rule_p95_ms"] = p95.get("window_to_rule")
        return out


def current_interfaces(now=None):
    """The sensor's latest per interface readings, or none when they are stale."""
    import interface_readings
    snap = interface_readings.snapshot(now)
    if snap["stale"]:
        return []
    return snap["interfaces"]


def run_system_sampler():
    """Thread body: one sample every SYSTEM_SAMPLE_INTERVAL_SECS."""
    interval = config.SYSTEM_SAMPLE_INTERVAL_SECS
    if interval <= 0:
        return
    sampler = Sampler()
    while True:
        try:
            now = time.time()
            db.log_system_sample(now, sampler.sample(now), current_interfaces(now))
        except Exception as e:
            logging.error(f"[-] System sampler error: {e}")
        time.sleep(interval)
