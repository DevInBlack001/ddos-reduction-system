#!/bin/bash
# One-off: re-run only the DDoS block of the campaign, against a fresh
# remote CSV, after the Normal and Flash Crowd blocks of a full
# run_campaign.sh pass already captured clean data but the DDoS block was
# degraded by attacker-VM resource exhaustion (see traffic-gen scenario
# fixes, 2026-12-09). Kept as a recovery tool, run from Lab Control.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
REMOTE_TRAIN_CSV="/root/campaign_training_ddos_rerun.csv"
CSV_OUT="$SCRIPT_DIR/campaign_training_ddos_rerun.csv"

source "$SCRIPT_DIR/campaign/common.sh"
source "$SCRIPT_DIR/campaign/ddos.sh"

log "=== setup (DDoS-only rerun) ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

run_ddos_sessions

log "=== DDoS rerun complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
