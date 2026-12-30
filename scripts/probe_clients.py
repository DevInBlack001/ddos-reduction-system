#!/usr/bin/env python3
"""Fixed rate HTTP client probe for the service preservation validation.

Sends one GET at a time to a random target, from a random address of the pool,
and prints one line per request: epoch seconds, 1 or 0 (answered with a status
under 500), latency in milliseconds. Run it on the lab host that owns the
addresses.

Usage: probe_clients.py TARGETS_FILE SOURCES_FILE SECONDS RATE_PER_SEC
TARGETS_FILE holds one ip:port per line, SOURCES_FILE one address per line.
"""
import http.client
import random
import sys
import time

MAX_LINES = 200000
TIMEOUT_SECS = 3.0


def read_lines(path):
    with open(path) as f:
        return [ln.strip() for ln in f if ln.strip()]


def main(argv):
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    targets = []
    for ln in read_lines(argv[1]):
        host, _, port = ln.partition(":")
        targets.append((host, int(port or 80)))
    sources = read_lines(argv[2])
    seconds, rate = float(argv[3]), float(argv[4])
    if not targets or not sources or seconds <= 0 or rate <= 0:
        print("targets, sources, seconds and rate must all be set", file=sys.stderr)
        return 2
    interval = 1.0 / rate
    end = time.time() + seconds
    lines = 0
    while time.time() < end and lines < MAX_LINES:
        started = time.time()
        host, port = random.choice(targets)
        src = random.choice(sources)
        ok = 0
        try:
            conn = http.client.HTTPConnection(host, port, timeout=TIMEOUT_SECS, source_address=(src, 0))
            conn.request("GET", "/")
            resp = conn.getresponse()
            resp.read(4096)
            ok = 1 if resp.status < 500 else 0
            conn.close()
        except OSError:
            ok = 0
        latency_ms = (time.time() - started) * 1000.0
        print(f"{started:.3f},{ok},{latency_ms:.1f}", flush=True)
        lines += 1
        wait = interval - (time.time() - started)
        if wait > 0:
            time.sleep(wait)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
