#!/bin/sh
# pin-block-map.sh: pins the sensor's XDP block map where Stage 2 can open it.
#
# Run by systemd as root after the sensor starts (ExecStartPost). The sensor
# runs as an unprivileged account that cannot reach /sys/fs/bpf, so root pins
# the map by name into a directory only root can use. The sensor loads its
# object a moment after it starts, so this retries for a while. Exit status 1
# means the map never appeared (the pcap backend loads none), which leaves
# only the netfilter backends in use.

PIN_DIR="${FLOD_BPF_PIN_DIR:-/sys/fs/bpf/flod}"
PIN="$PIN_DIR/block_v4"
BPFTOOL="$(command -v bpftool)"

[ -n "$BPFTOOL" ] || exit 1

i=0
while [ "$i" -lt 30 ]; do
    if install -d -m 0700 "$PIN_DIR" 2>/dev/null; then
        rm -f "$PIN"
        if "$BPFTOOL" map pin name BLOCK_V4 "$PIN" 2>/dev/null; then
            exit 0
        fi
    fi
    i=$((i + 1))
    sleep 1
done
exit 1
