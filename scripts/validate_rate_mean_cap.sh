#!/usr/bin/env bash
# =============================================================================
# validate_rate_mean_cap.sh: confirms two learned-baseline guards live, both
# already unit-tested in stage1/src/analysis.rs but never checked against a
# real, running deployment before this script existed.
# =============================================================================
#
# 1. rate_mean_cap (--rate-mean-cap-ratio / --rate-mean-cap-floor, task that
#    replaced a single flat global cap with one relative to each target's own
#    peacetime reference). traffic-gen/scenarios/wide_crowd_surge pushes one
#    target's rate into DDoS territory while deliberately staying distributed
#    enough to read as Flash Crowd, so it never trips the freeze and the fast
#    accumulator keeps trying to learn it the whole run. The script pulls
#    that target's baselines.json entry before and after and checks the
#    learned mean never climbed past its cap.
# 2. V9's relative rate sigma floor/ceiling: the anomaly boundary logged for
#    two targets with different baseline rates should differ, each
#    proportional to its own mean, not the same flat number (the bug V9
#    fixed). The script compares the two targets' most recent boundary
#    values; needs a second, already-warmed-up protected host with a
#    meaningfully different baseline rate.
#
# This does not replace scripts/benchmark_live.sh: it checks these two guards
# in isolation. SURGE_TARGET must already be receiving enough steady traffic
# to complete Stage 1's warm-up before this script runs.
#
# Usage: bash scripts/validate_rate_mean_cap.sh <config-file>
# See scripts/validate_rate_mean_cap.example.env for the format.
set -uo pipefail

CONFIG="${1:-}"
if [ -z "$CONFIG" ] || [ ! -f "$CONFIG" ]; then
    echo "Usage: bash scripts/validate_rate_mean_cap.sh <config-file>" >&2
    echo "See scripts/validate_rate_mean_cap.example.env for the format." >&2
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
: "${BASELINE_PATH:=/var/lib/ddos_stage1/baselines.json}"
: "${CROWD_HOST:?set in config}"
: "${CROWD_SSH_KEY:?set in config}"
: "${SURGE_TARGET:?set in config, host:port}"
: "${COMPARE_TARGET_IP:?set in config, an already-warmed-up second host}"
: "${SURGE_DURATION_SECS:=300}"
: "${SURGE_CLIENTS_PER_ADDR:=15}"

log() { echo "[$(date +%H:%M:%S)] $*"; }

GW_SSH="ssh -i $GATEWAY_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10 $GATEWAY_HOST"
CROWD_SSH="ssh -i $CROWD_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10 $CROWD_HOST"
CROWD_SCP="scp -i $CROWD_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10"

SURGE_IP="${SURGE_TARGET%%:*}"

baseline_field() {
    # baseline_field <ip> <field>
    $GW_SSH "python3 -c \"
import json
d = json.load(open('$BASELINE_PATH'))
v = d.get('victims', {}).get('$1')
print(v.get('$2') if v else '')
\""
}

log "reading $SURGE_IP's baseline before the surge"
cap_ratio=$($GW_SSH "systemctl show -p Environment '$STAGE1_UNIT' 2>/dev/null; cat /proc/\$(systemctl show -p MainPID --value '$STAGE1_UNIT')/cmdline 2>/dev/null | tr '\0' ' '" \
    | grep -o -- '--rate-mean-cap-ratio [0-9.]*' | awk '{print $2}')
cap_floor=$($GW_SSH "cat /proc/\$(systemctl show -p MainPID --value '$STAGE1_UNIT')/cmdline 2>/dev/null | tr '\0' ' '" \
    | grep -o -- '--rate-mean-cap-floor [0-9.]*' | awk '{print $2}')
cap_ratio="${cap_ratio:-5.0}"
cap_floor="${cap_floor:-10000.0}"
log "effective cap: max(peacetime_rate_ref * $cap_ratio, $cap_floor)"

peacetime_ref_before=$(baseline_field "$SURGE_IP" peacetime_rate_ref)
mean_before=$(baseline_field "$SURGE_IP" rate_mean)
log "before: rate_mean=${mean_before:-unknown}, peacetime_rate_ref=${peacetime_ref_before:-unknown}"

log "deploying wide_crowd_surge to $CROWD_HOST if needed"
$CROWD_SCP "$(dirname "$0")/../traffic-gen/scenarios/wide_crowd_surge" "$CROWD_HOST:/root/wide_crowd_surge" \
    && $CROWD_SSH "chmod +x /root/wide_crowd_surge"

SURGE_TARGET_FILE=/root/validate_rate_cap_target.txt
$CROWD_SSH "echo '$SURGE_TARGET' > $SURGE_TARGET_FILE"

log "starting wide_crowd_surge against $SURGE_TARGET for ${SURGE_DURATION_SECS}s"
$CROWD_SSH "cd /root && nohup ./wide_crowd_surge $SURGE_TARGET_FILE /root/source_ips.txt $SURGE_DURATION_SECS $SURGE_CLIENTS_PER_ADDR \
    > /root/validate_rate_cap_surge.log 2>&1 & echo \$! > /root/validate_rate_cap_surge.pid"

log "waiting ${SURGE_DURATION_SECS}s for the surge to finish"
sleep "$SURGE_DURATION_SECS"
sleep 5

peacetime_ref_after=$(baseline_field "$SURGE_IP" peacetime_rate_ref)
mean_after=$(baseline_field "$SURGE_IP" rate_mean)
log "after: rate_mean=${mean_after:-unknown}, peacetime_rate_ref=${peacetime_ref_after:-unknown}"

if [ -z "$mean_after" ]; then
    log "FAIL: could not read $SURGE_IP's rate_mean from $BASELINE_PATH after the surge"
    exit 1
fi

ref_for_cap="${peacetime_ref_after:-${peacetime_ref_before:-0}}"
effective_cap=$(python3 -c "print(max(float('$ref_for_cap' or 0) * $cap_ratio, $cap_floor))")
cap_ok=$(python3 -c "print(1 if $mean_after <= $effective_cap else 0)")

if [ "$cap_ok" = "1" ]; then
    log "PASS: rate_mean ($mean_after) stayed at or under the cap ($effective_cap) through a sustained, non-freezing surge"
else
    log "FAIL: rate_mean ($mean_after) exceeded the cap ($effective_cap); the learned baseline absorbed the surge uncapped"
fi

log "comparing anomaly boundaries for $SURGE_IP vs $COMPARE_TARGET_IP (V9 relative sigma floor/ceiling)"
boundary_surge=$($GW_SSH "journalctl -u '$STAGE1_UNIT' --no-pager | grep 'victim=$SURGE_IP' | grep -o 'boundary=[0-9.]*' | tail -1")
boundary_compare=$($GW_SSH "journalctl -u '$STAGE1_UNIT' --no-pager | grep 'victim=$COMPARE_TARGET_IP' | grep -o 'boundary=[0-9.]*' | tail -1")
log "$SURGE_IP: $boundary_surge | $COMPARE_TARGET_IP: $boundary_compare"

sigma_ok=0
if [ -n "$boundary_surge" ] && [ -n "$boundary_compare" ] && [ "$boundary_surge" != "$boundary_compare" ]; then
    sigma_ok=1
    log "PASS: the two targets' anomaly boundaries differ, consistent with a per-target relative floor/ceiling"
else
    log "FAIL (or inconclusive): could not confirm the two targets have distinct, relative boundaries"
fi

[ "$cap_ok" = "1" ] && [ "$sigma_ok" = "1" ]
