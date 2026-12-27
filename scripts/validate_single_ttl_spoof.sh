#!/usr/bin/env bash
# =============================================================================
# validate_single_ttl_spoof.sh: check that a forged source flood with one TTL
# and one TCP window draws DDoS verdicts on the real gateway, on both backends.
# =============================================================================
#
# The saved baseline is moved aside per backend so the sensor learns a fresh
# one from Normal traffic (a flood during warm-up would become the baseline),
# and the original baseline and capture mode are put back at the end. After
# warm-up the attacker runs the fixed mode flood (one TTL, one window, a forged
# source per packet) at every protected host.
#
# Checks per backend, each PASS or FAIL:
#   1. The sensor finishes warm-up on every protected host with Normal traffic.
#   2. No DDoS verdict is logged during the Normal only period.
#   3. The sensor flags windows during the flood.
#   4. Stage 2 gives a DDoS verdict on at least VERDICT_MIN_PERCENT of the
#      flagged windows (a starting point, 50 by default, not a proven value).
#
# Usage: bash scripts/validate_single_ttl_spoof.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY, FLOOD_SECS, MODES,
#   VERDICT_MIN_PERCENT, TARGETS
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
FLOOD_SECS="${FLOOD_SECS:-120}"
MODES="${MODES:-kernel pcap}"
VERDICT_MIN_PERCENT="${VERDICT_MIN_PERCENT:-50}"
TARGETS="${TARGETS:-5}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

WORK=/root/single_ttl_validation
BASELINES=/var/lib/ddos_stage1/baselines.json
DEPLOY_ENV=/etc/ddos_stage1/deploy.env

restore() {
    atk "pkill hping3 2>/dev/null; pkill -f '[a]ttack_raw_spoof' 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill locust 2>/dev/null; true" >/dev/null 2>&1
    gw "systemctl stop ddos-stage1 ddos-stage2; \
        if [ -f $WORK/deploy.env.original ]; then cp -p $WORK/deploy.env.original $DEPLOY_ENV; fi; \
        if [ -f $WORK/baselines.original ]; then cp -p $WORK/baselines.original $BASELINES; fi; \
        systemctl start ddos-stage2 ddos-stage1" >/dev/null 2>&1
}
trap restore EXIT

gw "mkdir -p $WORK; cp -p $BASELINES $WORK/baselines.original; cp -p $DEPLOY_ENV $WORK/deploy.env.original" \
    || { echo "could not reach the gateway" >&2; exit 2; }

for MODE in $MODES; do
    echo
    echo "=== backend: $MODE ==="
    crowd "pkill locust 2>/dev/null; true" >/dev/null 2>&1
    crowd "cd /root && nohup setsid locust -f locust.py --headless -u 100 -r 10 --run-time 1800s > /root/single_ttl_normal.log 2>&1 < /dev/null &" >/dev/null 2>&1
    sleep 3

    gw "systemctl stop ddos-stage1 ddos-stage2; rm -f $BASELINES; \
        cp -p $WORK/deploy.env.original $DEPLOY_ENV; \
        sed -i 's/--capture-mode [a-z]*/--capture-mode $MODE/' $DEPLOY_ENV; \
        systemctl start ddos-stage2 ddos-stage1"
    START="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"
    echo "sensor restarted at $START, waiting for warm-up"

    COMPLETE=0
    for _ in $(seq 1 90); do
        COMPLETE="$(gw "journalctl -u ddos-stage1 --since '$START' --no-pager | grep -c 'warm-up complete'")"
        [ "${COMPLETE:-0}" -ge "$TARGETS" ] && break
        sleep 10
    done
    [ "${COMPLETE:-0}" -ge "$TARGETS" ]
    result "[$MODE] Warm-up finishes on $TARGETS hosts with Normal traffic (${COMPLETE:-0} done)" $?

    sleep 40
    FLOOD_AT="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"
    EARLY="$(gw "journalctl -u ddos-stage2 --since '$START' --until '$FLOOD_AT' --no-pager | grep -c 'Class-2 window'")"
    [ "${EARLY:-1}" -eq 0 ]
    result "[$MODE] No DDoS verdict during the Normal only period (${EARLY:-?} verdicts)" $?

    atk "timeout $((FLOOD_SECS + 10)) /usr/local/bin/attack_rand_spoof /root/targets.txt $FLOOD_SECS fixed >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
    FLOOD_END="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"

    FLAGGED="$(gw "journalctl -u ddos-stage1 --since '$FLOOD_AT' --until '$FLOOD_END' --no-pager | grep -c 'ANOMALY window'")"
    VERDICTS="$(gw "journalctl -u ddos-stage2 --since '$FLOOD_AT' --until '$FLOOD_END' --no-pager | grep -c 'Class-2 window'")"
    [ "${FLAGGED:-0}" -gt 0 ]
    result "[$MODE] The sensor flags windows during the flood (${FLAGGED:-0} flagged)" $?

    python3 -c "import sys; f, v, m = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]); sys.exit(0 if f > 0 and 100.0 * v / f >= m else 1)" \
        "${FLAGGED:-0}" "${VERDICTS:-0}" "$VERDICT_MIN_PERCENT"
    PCT="$(python3 -c "import sys; f, v = int(sys.argv[1]), int(sys.argv[2]); print(round(100.0 * v / f, 1) if f else 0)" "${FLAGGED:-0}" "${VERDICTS:-0}")"
    result "[$MODE] DDoS verdicts on at least $VERDICT_MIN_PERCENT% of flagged windows (${VERDICTS:-0} of ${FLAGGED:-0}, $PCT%)" $?
done

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
