#!/bin/bash
# Captures extra DDoS sessions with varied shapes (distributed, concentrated,
# low rate overlapping Normal, fixed port, fingerprint, protocol shift) and TTL
# diverse Flash Crowd sessions, so the three classes of the training set end up
# closer in size. Same fixtures and capture path as run_campaign.sh.
#
# Usage: ./run_balance_campaign.sh [path/to/lab.conf] [output.csv]
# Environment (optional): TTL_MIXED_SESSIONS (default 6)
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
if [[ ! -f "$CONF" ]]; then
    echo "No config at $CONF. Copy lab.conf.example to lab.conf and fill in your lab's addresses first." >&2
    exit 1
fi
# shellcheck source=/dev/null
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
REMOTE_TRAIN_CSV="/root/balance_training.csv"
CSV_OUT="${2:-$SCRIPT_DIR/balance_training.csv}"
TTL_MIXED_SESSIONS="${TTL_MIXED_SESSIONS:-6}"

# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/common.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/ddos.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/ttl_mixed.sh"

log "=== setup ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
push_ttl_mixed_scripts
setup_fixtures

session_ddos 101 attack_mp "$(rand_range 75 105)"
session_ddos 102 concentrated_flood "$(jitter 90) 1"
session_ddos 103 concentrated_low_rate "$(jitter 90) 2 $(rate_arg 20 15 30)"
session_ddos 104 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
session_ddos 105 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
session_ddos 106 proto_shift "$(rand_range 75 105) $(rand_range 22 38)"
session_ddos 107 low_and_slow "$(jitter 90) $(rate_arg 20 15 25)"
session_ddos 108 concentrated_low_rate "$(jitter 90) 3 $(rate_arg 18 10 25)"
run_ttl_mixed_sessions

log "=== balance campaign complete, tearing down fixtures and restoring stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
