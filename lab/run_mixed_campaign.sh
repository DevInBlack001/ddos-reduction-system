#!/bin/bash
# Captures Normal (label 0) sessions that gain a Flash Crowd on top (label 1),
# each restarting Stage 1 fresh so every session draws its own baseline. Same
# fixtures and capture path as run_campaign.sh.
#
# Usage: ./run_mixed_campaign.sh [path/to/lab.conf] [output.csv]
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
REMOTE_TRAIN_CSV="/root/mixed_training.csv"
CSV_OUT="${2:-$SCRIPT_DIR/mixed_training.csv}"

# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/common.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/mixed.sh"

log "=== setup ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

run_mixed_sessions

log "=== Mixed campaign complete, tearing down fixtures and restoring stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
