#!/bin/bash
# Captures connection and flow state sessions: distributed connection hold, low
# rate UDP pseudo flows and a low rate SYN trickle (label 2), and long lived
# keep alive clients (label 0). Each session restarts Stage 1 fresh so it draws
# its own baseline. Same fixtures and capture path as run_campaign.sh.
#
# Usage: ./run_flow_state_campaign.sh [path/to/lab.conf] [output.csv]
# Environment (optional): FLOW_SCENARIOS, FLOW_SESSIONS, FLOW_SESSION_SECS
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
REMOTE_TRAIN_CSV="/root/flow_state_training.csv"
CSV_OUT="${2:-$SCRIPT_DIR/flow_state_training.csv}"

# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/common.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/flow_state.sh"

log "=== setup ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
push_flow_state_scripts
setup_fixtures

run_flow_state_sessions

log "=== flow state campaign complete, tearing down fixtures and restoring stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
