#!/bin/bash
# Captures a batch of labelled training sessions against a real lab network:
# Normal, Flash Crowd, and DDoS, each restarting Stage 1 fresh so every
# session draws its own independent baseline (see docs/training.md).
#
# This is the orchestrator only. The actual session definitions live in
# campaign/normal.sh, campaign/flash_crowd.sh, and campaign/ddos.sh, one
# file per label, so adding or tuning a scenario does not mean scrolling
# through everything else this script does. campaign/common.sh holds the
# SSH wrappers, fixture setup/teardown, Stage 1 control, and the
# rand_range/jitter helpers every session file uses so no two sessions,
# and no two runs of this script, produce the same traffic fingerprint.
#
# Usage: ./run_campaign.sh [path/to/lab.conf]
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
CSV_OUT="${2:-$SCRIPT_DIR/campaign_training.csv}"

# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/common.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/normal.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/flash_crowd.sh"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/ddos.sh"

if [[ "${CAMPAIGN_RESUME:-0}" != "1" ]]; then
    campaign_reset_progress
    campaign_clear_pause
fi

log "=== setup ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

run_normal_sessions
run_flash_crowd_sessions
run_ddos_sessions

log "=== campaign complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
