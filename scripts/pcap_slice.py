#!/usr/bin/env python3
"""Cut the packets of one interface and one time span out of a benchmark
recording and write them as a classic pcap file.

A recording (scripts/benchmark_live.sh with RECORD_PCAP=1) is a folder of
rotated files named <interface>_<stamp>.pcap[N][.gz]. This tool reads the files
of one interface in order, keeps the packets whose capture time is in
[START, END) and writes them with their original timestamps.

Usage:
  pcap_slice.py PCAP_DIR INTERFACE START_EPOCH END_EPOCH OUT.pcap
  pcap_slice.py --interfaces PCAP_DIR
"""
import gzip
import io
import os
import re
import struct
import sys

MAX_FILES = 5000
MAX_RECORD = 262144
NAME_RE = re.compile(r"^(?P<iface>[A-Za-z0-9_.:-]+?)_(?P<stamp>\d{8}T\d{6})\.pcap(?P<n>\d*)(?:\.gz)*$")
MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1000),
    b"\xa1\xb2\xc3\xd4": (">", 1000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),
    b"\xa1\xb2\x3c\x4d": (">", 1),
}


def open_pcap(path):
    """Open a pcap file, undoing any number of gzip layers."""
    stream = io.BufferedReader(open(path, "rb"))
    while stream.peek(2)[:2] == b"\x1f\x8b":
        stream = io.BufferedReader(gzip.GzipFile(fileobj=stream, mode="rb"))
    return stream


def list_files(pcap_dir, interface):
    """Files of one interface in capture order."""
    found = []
    for name in os.listdir(pcap_dir):
        m = NAME_RE.match(name)
        if m and m.group("iface") == interface:
            found.append((m.group("stamp"), int(m.group("n") or 0), os.path.join(pcap_dir, name)))
    found.sort()
    return [path for _, _, path in found[:MAX_FILES]]


def list_interfaces(pcap_dir):
    names = set()
    for name in os.listdir(pcap_dir):
        m = NAME_RE.match(name)
        if m:
            names.add(m.group("iface"))
    return sorted(names)


def read_header(stream):
    head = stream.read(24)
    if len(head) < 24 or head[:4] not in MAGICS:
        raise ValueError("not a classic pcap file")
    order, unit = MAGICS[head[:4]]
    return head, order, unit


def records(stream, order, unit):
    """Yield (seconds as a float, raw 16 byte record header, packet bytes)."""
    while True:
        rec = stream.read(16)
        if len(rec) < 16:
            return
        sec, frac, incl, _orig = struct.unpack(order + "IIII", rec)
        if incl > MAX_RECORD:
            return
        data = stream.read(incl)
        if len(data) < incl:
            return
        yield sec + frac * unit / 1e9, rec, data


def first_timestamp(path):
    try:
        stream = open_pcap(path)
        _head, order, unit = read_header(stream)
        for ts, _rec, _data in records(stream, order, unit):
            return ts
    except (OSError, ValueError, EOFError):
        return None
    return None


def slice_files(pcap_dir, interface, start, end, out_path):
    """Write the packets in [start, end) and return (packets, bytes)."""
    files = list_files(pcap_dir, interface)
    firsts = [first_timestamp(p) for p in files]
    chosen = []
    for i, path in enumerate(files):
        first = firsts[i]
        if first is None or first >= end:
            continue
        later = [t for t in firsts[i + 1:] if t is not None]
        if later and later[0] <= start:
            continue
        chosen.append(path)
    packets = total = 0
    header = None
    tmp = out_path + ".part"
    with open(tmp, "wb") as out:
        for path in chosen:
            try:
                stream = open_pcap(path)
                head, order, unit = read_header(stream)
                if header is None:
                    header = head
                    out.write(head)
                elif head != header:
                    continue
                for ts, rec, data in records(stream, order, unit):
                    if ts >= end:
                        break
                    if ts >= start:
                        out.write(rec)
                        out.write(data)
                        packets += 1
                        total += len(data)
            except (OSError, EOFError):
                continue
        if header is None:
            out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    os.replace(tmp, out_path)
    return packets, total


def main(argv):
    if len(argv) == 3 and argv[1] == "--interfaces":
        print("\n".join(list_interfaces(argv[2])))
        return 0
    if len(argv) != 6:
        print(__doc__, file=sys.stderr)
        return 2
    _, pcap_dir, interface, start, end, out_path = argv
    packets, total = slice_files(pcap_dir, interface, float(start), float(end), out_path)
    print(f"{interface}: {packets} packets, {total} bytes -> {out_path}")
    return 0 if packets else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
