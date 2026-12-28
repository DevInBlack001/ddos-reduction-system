#!/bin/bash
# One-off: re-run only Flash Crowd session 12 (wide_crowd_surge) against a
# fresh remote CSV. The original run #2 session 12 was contaminated on
# 2026-12-10: the local orchestrator was killed for an emergency low-power
# pause a split second before its own cleanup step ran, leaving that
# session's curl flood running against the victim for roughly two extra
# minutes before being killed directly. Kept as a recovery
# tool, run from Lab Control.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
REMOTE_TRAIN_CSV="/root/campaign_training_fc12_rerun.csv"
CSV_OUT="$SCRIPT_DIR/campaign_training_fc12_rerun.csv"

source "$SCRIPT_DIR/campaign/common.sh"
source "$SCRIPT_DIR/campaign/flash_crowd.sh"

log "=== setup (Flash Crowd session 12 rerun) ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

session_flash_crowd 12 wide_crowd_surge "$(rate_arg 25 20 30) 0"

log "=== Flash Crowd session 12 rerun complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
