#!/bin/bash
# One-off: re-run only the slowloris session, against a fresh remote CSV,
# after run #1's own slowloris session was captured while the lab's HTTP
# listener fixture had silently died (see common.sh's setup_fixtures fix
# and slowloris's own refill-loop fix, 2026-12-10). Kept as a recovery
# tool, run from Lab Control.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
REMOTE_TRAIN_CSV="/root/campaign_training_slowloris_rerun.csv"
CSV_OUT="$SCRIPT_DIR/campaign_training_slowloris_rerun.csv"

source "$SCRIPT_DIR/campaign/common.sh"
source "$SCRIPT_DIR/campaign/ddos.sh"

log "=== setup (slowloris-only rerun) ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

session_ddos 1 slowloris "$(rand_range 90 150) $(rand_range 120 180)"

log "=== slowloris rerun complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
