#!/bin/bash
# Real HTTP client loop, run inside a container. Several containers share one
# Docker network bound to a single host address via host_binding_ipv4, so
# traffic from everyone on that network reaches the target looking like it
# came from one real NAT'd address, the same shape a carrier or campus NAT
# produces for many real users.
#
# Usage: client_loop.sh <target_host> <target_port> <min_sleep> <max_sleep>
TARGET_HOST="${1:?target host required}"
TARGET_PORT="${2:?target port required}"
MIN_SLEEP="${3:-0.5}"
MAX_SLEEP="${4:-2}"

while true; do
    curl -s -o /dev/null "http://${TARGET_HOST}:${TARGET_PORT}/" || true
    sleep "$(awk -v a="$MIN_SLEEP" -v b="$MAX_SLEEP" -v r="$RANDOM" 'BEGIN{srand(r); print a+rand()*(b-a)}')"
done
