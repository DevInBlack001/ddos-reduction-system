#!/bin/bash
# Docker-based NAT crowd: several containers behind each of a handful of
# real host-bound addresses, replacing the VM-based ip-addr-alias version of
# nat_crowd. Runs on the hypervisor (this machine), which already routes
# directly to the lab subnet.
#
# Usage: ./run_nat_crowd.sh up|down [target_host] [target_port] [num_addresses] [containers_per_address]
set -euo pipefail

ACTION="${1:?up or down required}"
TARGET_HOST="${2:-10.0.0.20}"
TARGET_PORT="${3:-80}"
NUM_ADDRS="${4:-5}"
PER_ADDR="${5:-6}"

BRIDGE_IFACE="virbr-lab1"
BASE_OCTET=60   # 192.168.15.60 .. 192.168.15.(60+NUM_ADDRS-1), clear of every
                # other host and pool already in use on this subnet.
IMAGE="flod-nat-crowd:latest"

up() {
    docker build -t "$IMAGE" "$(dirname "$0")"

    for i in $(seq 0 $((NUM_ADDRS - 1))); do
        addr="192.168.15.$((BASE_OCTET + i))"
        net="flod_nat_${i}"
        ip addr add "${addr}/32" dev "$BRIDGE_IFACE" 2>/dev/null
        ip addr show "$BRIDGE_IFACE" | grep -q "$addr" || {
            echo "FATAL: ${addr} was not added to ${BRIDGE_IFACE} (needs root, or re-run with sudo)" >&2
            exit 1
        }
        docker network create \
            --driver bridge \
            --subnet "172.30.$((100 + i)).0/24" \
            -o "com.docker.network.bridge.host_binding_ipv4=${addr}" \
            "$net" >/dev/null 2>&1 || true

        for c in $(seq 1 "$PER_ADDR"); do
            docker run -d --rm --network "$net" \
                --name "flod_nat_${i}_${c}" \
                "$IMAGE" "$TARGET_HOST" "$TARGET_PORT" 0.5 2 >/dev/null
        done
        echo "address ${addr}: ${PER_ADDR} containers started"
    done
    echo "Docker NAT crowd up: ${NUM_ADDRS} addresses x ${PER_ADDR} containers = $((NUM_ADDRS * PER_ADDR)) real clients"
}

down() {
    for i in $(seq 0 $((NUM_ADDRS - 1))); do
        addr="192.168.15.$((BASE_OCTET + i))"
        net="flod_nat_${i}"
        for c in $(seq 1 "$PER_ADDR"); do
            docker stop "flod_nat_${i}_${c}" >/dev/null 2>&1 || true
        done
        docker network rm "$net" >/dev/null 2>&1 || true
        ip addr del "${addr}/32" dev "$BRIDGE_IFACE" 2>/dev/null || true
    done
    echo "Docker NAT crowd torn down"
}

case "$ACTION" in
    up) up ;;
    down) down ;;
    *) echo "usage: $0 up|down [target_host] [target_port] [num_addresses] [containers_per_address]"; exit 1 ;;
esac
