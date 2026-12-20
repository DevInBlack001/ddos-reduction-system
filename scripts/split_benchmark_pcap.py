#!/usr/bin/env python3
"""Split a benchmark session pcap into one gzip file per traffic phase.

benchmark_live.sh writes phase_boundaries.tsv (phase name, UTC start time)
for each backend run. This reads the session pcap once and writes every
packet to the phase it falls in, so each traffic class (Normal, Flash Crowd,
Attacker, and their combinations) can be used on its own.

Usage:
    split_benchmark_pcap.py <session.pcap> <outdir> <backend>=<phase_boundaries.tsv> ...

Example:
    split_benchmark_pcap.py capture.pcap lab/pcaps/benchmark_20261219 \\
        kernel=session/kernel_run1/phase_boundaries.tsv \\
        pcap=session/pcap_run1/phase_boundaries.tsv

Phases named gap_* and the session_start/session_end markers are skipped.
Boundary times are UTC, matching the capture's own timestamps.
"""
import bisect
import datetime
import gzip
import os
import struct
import sys

SKIP = ("gap_", "session_start", "session_end")


def read_boundaries(path):
    rows = []
    with open(path) as f:
        for line in f:
            name, _, stamp = line.rstrip("\n").partition("\t")
            if not name or not stamp:
                continue
            when = datetime.datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S.%f")
            when = when.replace(tzinfo=datetime.timezone.utc)
            rows.append((name, when.timestamp()))
    return rows


def build_intervals(specs):
    """Return sorted (start, end, backend, index, name) for every kept phase."""
    intervals = []
    for backend, path in specs:
        rows = read_boundaries(path)
        for i, (name, start) in enumerate(rows[:-1]):
            if name.startswith(SKIP) or name in SKIP:
                continue
            intervals.append((start, rows[i + 1][1], backend, i, name))
    intervals.sort()
    return intervals


def main(argv):
    if len(argv) < 4:
        print(__doc__)
        return 1
    pcap_path, outdir = argv[1], argv[2]
    specs = []
    for arg in argv[3:]:
        backend, _, path = arg.partition("=")
        specs.append((backend, path))
    intervals = build_intervals(specs)
    starts = [iv[0] for iv in intervals]

    outputs = {}
    counts = {}
    with open(pcap_path, "rb") as src:
        header = src.read(24)
        magic = struct.unpack("<I", header[:4])[0]
        if magic == 0xA1B2C3D4:
            scale = 1e-6
        elif magic == 0xA1B23C4D:
            scale = 1e-9
        else:
            print("Unsupported pcap magic, expected a little endian libpcap file")
            return 1
        unpack = struct.Struct("<IIII").unpack_from
        buf = b""
        pos = 0
        eof = False
        current = -1
        current_file = None
        while True:
            if len(buf) - pos < 16 + 65536 and not eof:
                chunk = src.read(64 * 1024 * 1024)
                if not chunk:
                    eof = True
                else:
                    buf = buf[pos:] + chunk
                    pos = 0
            if len(buf) - pos < 16:
                break
            sec, frac, caplen, _ = unpack(buf, pos)
            end = pos + 16 + caplen
            if end > len(buf):
                break
            ts = sec + frac * scale
            idx = bisect.bisect_right(starts, ts) - 1
            if idx >= 0 and ts < intervals[idx][1]:
                if idx != current:
                    current = idx
                    start, _, backend, i, name = intervals[idx]
                    path = os.path.join(outdir, backend, "%02d_%s.pcap.gz" % (i, name))
                    if path not in outputs:
                        os.makedirs(os.path.dirname(path), exist_ok=True)
                        outputs[path] = gzip.open(path, "wb", compresslevel=6)
                        outputs[path].write(header)
                        counts[path] = 0
                    current_file = outputs[path]
                    current_path = path
                current_file.write(buf[pos:end])
                counts[current_path] += 1
            pos = end
    for f in outputs.values():
        f.close()
    for path in sorted(counts):
        print("%9d packets  %s" % (counts[path], path))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
