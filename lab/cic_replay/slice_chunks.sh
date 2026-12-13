#!/bin/bash
# Slices the Portmap-burst and Syn attack windows out of the extracted
# CIC-DDoS2019 03-11 PCAP archive, and splits the Syn chunk into
# fixed-size sub-bursts for the paced replay run_replay.sh expects.
# See README.md for why native-speed or single-piece replay does not work.
set -euo pipefail

CIC_DIR="${1:?usage: slice_chunks.sh <extracted-cic-pcap-dir> <output-dir>}"
OUT_DIR="${2:?usage: slice_chunks.sh <extracted-cic-pcap-dir> <output-dir>}"
mkdir -p "$OUT_DIR"

# Portmap-burst: the concentrated flood against the victim, confirmed by a
# per-minute tcpdump histogram to be the last ~3m48s of the Portmap block,
# not the whole 43-minute block (most of which carries little traffic to
# the actual victim IPs). Entirely inside file "_0".
editcap -A "2018-11-03 12:58:00" -B "2018-11-03 13:01:48" \
    "$CIC_DIR/SAT-03-11-2018_0" "$OUT_DIR/portmap_burst.pcap"

# Syn flood: a 20-minute slice starting where file "_0143" begins,
# confirmed to be a genuine concentrated flood against the victim.
editcap -A "2018-11-03 14:36:28" -B "2018-11-03 14:56:28" \
    "$CIC_DIR/SAT-03-11-2018_0143" "$OUT_DIR/syn_20min.pcap"

# Split into 200k-packet sub-bursts, replayed one at a time with a pause
# between each (see run_replay.sh): a single continuous replay of the
# whole chunk degrades over time even at a capped pps, sub-bursts do not.
editcap -c 200000 "$OUT_DIR/syn_20min.pcap" "$OUT_DIR/syn_sub.pcap"

echo "[+] Sliced chunks and sub-bursts written to $OUT_DIR"
ls -la "$OUT_DIR"
