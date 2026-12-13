#!/bin/bash
# Replays the sliced Portmap-burst chunk, then the Syn chunk's sub-bursts
# one at a time with a pause between each, all at a capped pps. See
# README.md for why neither native-speed nor a single uncapped replay of
# the whole Syn chunk works. Requires veth-tx to already exist and
# tcpreplay to hold cap_net_raw,cap_net_admin.
set -euo pipefail

OUT_DIR="${1:?usage: run_replay.sh <output-dir> [pps]}"
PPS="${2:-2000}"

date -u +"%Y-%m-%d %H:%M:%S.%6N" > "$OUT_DIR/portmap_replay_start.txt"
echo "portmap_burst replay starting: $(cat "$OUT_DIR/portmap_replay_start.txt")"
tcpreplay -i veth-tx --pps="$PPS" "$OUT_DIR/portmap_burst.pcap" > "$OUT_DIR/tcpreplay_portmap.log" 2>&1
date -u +"%Y-%m-%d %H:%M:%S.%6N" > "$OUT_DIR/portmap_replay_end.txt"
echo "portmap_burst done: $(cat "$OUT_DIR/portmap_replay_end.txt")"

sleep 10

date -u +"%Y-%m-%d %H:%M:%S.%6N" > "$OUT_DIR/syn_replay_start.txt"
echo "syn sub-bursts starting: $(cat "$OUT_DIR/syn_replay_start.txt")"
: > "$OUT_DIR/tcpreplay_syn.log"
for f in "$OUT_DIR"/syn_sub_*.pcap; do
    echo "  sub-burst: $f"
    tcpreplay -i veth-tx --pps="$PPS" "$f" >> "$OUT_DIR/tcpreplay_syn.log" 2>&1
    sleep 8
done
date -u +"%Y-%m-%d %H:%M:%S.%6N" > "$OUT_DIR/syn_replay_end.txt"
echo "syn done: $(cat "$OUT_DIR/syn_replay_end.txt")"
echo "ALL REPLAYS DONE"

echo
echo "=== EAGAIN counts (check before trusting the capture as clean) ==="
echo "portmap: $(grep -c EAGAIN "$OUT_DIR/tcpreplay_portmap.log" 2>/dev/null || echo 0)"
echo "syn:     $(grep -c EAGAIN "$OUT_DIR/tcpreplay_syn.log" 2>/dev/null || echo 0)"
