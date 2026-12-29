#!/usr/bin/env python3
"""UDP flood from the crowd VM, for the cross-interface isolation test.

Usage: udp_flood.py TARGETS_FILE SOURCES_FILE SECONDS [WORKERS]

TARGETS_FILE holds one ip:port per line and SOURCES_FILE one local address per
line. Each worker binds one socket per source address and sends small UDP
packets to random targets until the time is up.
"""
import os
import random
import socket
import sys
import time

MAX_LINES = 4096
MAX_WORKERS = 16


def read_lines(path):
    out = []
    with open(path, "r", encoding="ascii", errors="replace") as handle:
        for line in handle:
            line = line.strip()
            if line:
                out.append(line)
            if len(out) >= MAX_LINES:
                break
    return out


def worker(targets, sources, seconds):
    socks = []
    for src in sources:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((src, 0))
        except OSError:
            sock.close()
            continue
        socks.append(sock)
    if not socks:
        return
    payload = b"x" * 64
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for _ in range(500):
            host, port = random.choice(targets)
            try:
                random.choice(socks).sendto(payload, (host, port))
            except OSError:
                pass


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    targets = []
    for entry in read_lines(sys.argv[1]):
        host, _, port = entry.partition(":")
        if port.isdigit():
            targets.append((host, int(port)))
    sources = read_lines(sys.argv[2])
    seconds = int(sys.argv[3])
    workers = min(int(sys.argv[4]) if len(sys.argv) > 4 else 2, MAX_WORKERS)
    if not targets or not sources or seconds < 1:
        print("need targets, sources and a positive duration")
        return 2
    pids = []
    for _ in range(workers):
        pid = os.fork()
        if pid == 0:
            worker(targets, random.sample(sources, min(len(sources), 20)), seconds)
            os._exit(0)
        pids.append(pid)
    for pid in pids:
        os.waitpid(pid, 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
