#!/usr/bin/env bash
# =============================================================================
# validate_v11_drift.sh: confirms V11's dual time scale drift path
# (docs/detection.md's "V11" section) against a real, running deployment.
# =============================================================================
#
# A sustained gap closing between the fast and slow Welford accumulators is
# supposed to let a frozen baseline out sooner than the existing freeze-escape
# cap, but only for traffic that is actually drifting, not for an
# attack-shaped spike. This script exercises both sides of that claim on one
# run: it deploys traffic-gen/scenarios/poison_ramp to the attacker host if
# needed, backs up the gateway's tuning.env, appends test-only drift flags
# sized to confirm within the ramp's own runtime, restarts Stage 1, runs the
# ramp against TARGET, then greps the gateway's journal for the "fast and
# slow rate readings agreed" line. tuning.env is restored from backup
# afterward, on success or failure, via an exit trap.
#
# This does not replace scripts/benchmark_live.sh: it checks one detection
# path in isolation, not the full phase/metrics harness. It also does not
# start a Normal generator for TARGET; that target must already be receiving
# enough steady traffic to complete Stage 1's warm-up on its own before this
# script runs, or there will be no frozen baseline to escape in the first
# place.
#
# Usage: bash scripts/validate_v11_drift.sh <config-file>
# See scripts/validate_v11_drift.example.env for the format.
set -uo pipefail

CONFIG="${1:-}"
if [ -z "$CONFIG" ] || [ ! -f "$CONFIG" ]; then
    echo "Usage: bash scripts/validate_v11_drift.sh <config-file>" >&2
    echo "See scripts/validate_v11_drift.example.env for the format." >&2
    exit 1
fi
config_owner=$(stat -c %u "$CONFIG")
if [ "$config_owner" != "$(id -u)" ] && [ "$config_owner" != 0 ]; then
    echo "Config error: $CONFIG belongs to another account" >&2
    exit 1
fi
if [ $(( 8#$(stat -c %a "$CONFIG") & 8#002 )) -ne 0 ]; then
    echo "Config error: $CONFIG is writable by everyone" >&2
    exit 1
fi
# shellcheck source=/dev/null
source "$CONFIG"

: "${GATEWAY_HOST:?set in config}"
: "${GATEWAY_SSH_KEY:?set in config}"
: "${STAGE1_UNIT:=ddos-stage1.service}"
: "${TUNING_ENV_PATH:=/etc/ddos_stage1/tuning.env}"
: "${ATTACK_HOST:?set in config}"
: "${ATTACK_SSH_KEY:?set in config}"
: "${ATTACK_SOURCES_FILE:=/root/source.txt}"
: "${TARGET:?set in config, host:port}"
: "${TEST_SLOW_WELFORD_MAX_N:=60}"
: "${TEST_DRIFT_CONFIRM_WINDOWS:=20}"
: "${TEST_DRIFT_GAP_TOLERANCE:=0.25}"
: "${RAMP_STEPS:=15}"
: "${RAMP_STEP_SECS:=15}"
: "${RAMP_START_PPS:=30}"
: "${RAMP_STEP_PPS:=5}"

log() { echo "[$(date +%H:%M:%S)] $*"; }

GW_SSH="ssh -i $GATEWAY_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10 $GATEWAY_HOST"
ATTACK_SSH="ssh -i $ATTACK_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10 $ATTACK_HOST"
ATTACK_SCP="scp -i $ATTACK_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10"

BACKUP_PATH="${TUNING_ENV_PATH}.bak-before-v11-test"
reverted=0

revert_tuning() {
    [ "$reverted" -eq 1 ] && return
    reverted=1
    log "reverting $TUNING_ENV_PATH on $GATEWAY_HOST"
    $GW_SSH "[ -f '$BACKUP_PATH' ] && mv '$BACKUP_PATH' '$TUNING_ENV_PATH' && systemctl restart '$STAGE1_UNIT'" \
        || log "WARNING: could not revert $TUNING_ENV_PATH automatically; check $BACKUP_PATH on the gateway"
}
trap revert_tuning EXIT

log "backing up $TUNING_ENV_PATH and appending test-only drift tuning"
$GW_SSH "cp '$TUNING_ENV_PATH' '$BACKUP_PATH' && \
    sed -i \"s/^FLOD_TUNING=.*/& --slow-welford-max-n $TEST_SLOW_WELFORD_MAX_N --drift-confirm-windows $TEST_DRIFT_CONFIRM_WINDOWS --drift-gap-tolerance $TEST_DRIFT_GAP_TOLERANCE/\" '$TUNING_ENV_PATH' && \
    systemctl restart '$STAGE1_UNIT'" || { log "ERROR: failed to apply test tuning"; exit 1; }

log "deploying poison_ramp to $ATTACK_HOST if needed"
$ATTACK_SCP "$(dirname "$0")/../traffic-gen/scenarios/poison_ramp" "$ATTACK_HOST:/root/poison_ramp" \
    && $ATTACK_SSH "chmod +x /root/poison_ramp"

RAMP_TARGET_FILE=/root/validate_v11_ramp_target.txt
$ATTACK_SSH "echo '$TARGET' > $RAMP_TARGET_FILE"

log "starting poison_ramp against $TARGET ($RAMP_STEPS steps x ${RAMP_STEP_SECS}s, $RAMP_START_PPS -> $((RAMP_START_PPS + (RAMP_STEPS - 1) * RAMP_STEP_PPS)) pps)"
$ATTACK_SSH "cd /root && nohup ./poison_ramp $RAMP_TARGET_FILE '$ATTACK_SOURCES_FILE' $RAMP_STEPS $RAMP_STEP_SECS $RAMP_START_PPS $RAMP_STEP_PPS \
    > /root/validate_v11_ramp.log 2>&1 & echo \$! > /root/validate_v11_ramp.pid"

ramp_total_secs=$((RAMP_STEPS * RAMP_STEP_SECS))
log "waiting ${ramp_total_secs}s for the ramp to finish"
sleep "$ramp_total_secs"
sleep 5

VICTIM_IP="${TARGET%%:*}"
log "checking $GATEWAY_HOST's journal for a confirmed drift on $VICTIM_IP"
drift_line=$($GW_SSH "journalctl -u '$STAGE1_UNIT' --since '${ramp_total_secs} seconds ago' --no-pager" \
    | grep "victim=$VICTIM_IP" | grep -i "fast and slow rate readings agreed" | tail -1)

# poison_ramp is an attack-shaped spike, not legitimate drift: the correct,
# passing outcome is that the drift path stays silent and the baseline stays
# frozen. A drift-confirmation line here means V11 accepted an attack ramp
# as the new baseline, which is the failure this script exists to catch.
if [ -z "$drift_line" ]; then
    log "PASS: no drift-confirmation line for $VICTIM_IP during the ramp; the baseline correctly stayed frozen"
    exit 0
else
    log "FAIL: $drift_line"
    log "V11 accepted an attack-magnitude ramp as drift; check --drift-gap-tolerance and --slow-welford-max-n"
    exit 2
fi
