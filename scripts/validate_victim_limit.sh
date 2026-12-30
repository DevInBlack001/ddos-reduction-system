#!/usr/bin/env bash
# =============================================================================
# validate_victim_limit.sh: check that a flood of forged sources is held back
# by the victim limit on the real gateway (gap 9).
# =============================================================================
#
# Both services run as they do when installed. The saved baseline is moved
# aside so the sensor learns a fresh one from Normal traffic (a flood during
# warm-up would become the baseline), and it is put back at the end. After
# warm-up the attacker floods the protected hosts with a forged source per
# packet, then the script waits for the limits to expire.
#
# Checks, each PASS or FAIL:
#   1. The sensor finishes warm-up on every protected host with Normal traffic.
#   2. No victim limit is installed during the Normal only period.
#   3. The flood makes Stage 2 install a limit on at least one host.
#   4. The limits dropped packets (the count logged when each one is released).
#   5. Forwarded traffic is cut: at the busiest interval the sensor's egress is
#      under half of its ingress.
#   6. Every limit is released after it expires and no limit rule remains.
#   7. Once a limit covers a host the per flow fallback stands down: its
#      warnings stay under a small bound instead of one per window.
#
# Usage: bash scripts/validate_victim_limit.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY, FLOOD_SECS, LIMIT_WAIT_SECS
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
FLOOD_SECS="${FLOOD_SECS:-45}"
LIMIT_WAIT_SECS="${LIMIT_WAIT_SECS:-150}"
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

WORK=/root/victim_limit_validation
BASELINES=/var/lib/ddos_stage1/baselines.json

restore() {
    atk "pkill hping3 2>/dev/null; pkill -f attack_raw_spoof 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill locust 2>/dev/null; true" >/dev/null 2>&1
    gw "if [ -f $WORK/baselines.original ]; then systemctl stop ddos-stage1 ddos-stage2; \
        cp -p $WORK/baselines.original $BASELINES; fi; systemctl start ddos-stage2 ddos-stage1" >/dev/null 2>&1
}
trap restore EXIT

gw "mkdir -p $WORK; cp -p $BASELINES $WORK/baselines.original" || { echo "could not reach the gateway" >&2; exit 2; }

crowd "pkill locust 2>/dev/null; true" >/dev/null 2>&1
crowd "cd /root && nohup setsid locust -f locust.py --headless -u 100 -r 10 --run-time 1800s > /root/victim_limit_normal.log 2>&1 < /dev/null &" >/dev/null 2>&1
sleep 3

gw "systemctl stop ddos-stage1 ddos-stage2; rm -f $BASELINES; systemctl start ddos-stage2 ddos-stage1"
START="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"
echo "sensor restarted at $START, waiting for warm-up"

COMPLETE=0
for _ in $(seq 1 90); do
    COMPLETE="$(gw "journalctl -u ddos-stage1 --since '$START' --no-pager | grep -c 'warm-up complete'")"
    [ "${COMPLETE:-0}" -ge "$TARGETS" ] && break
    sleep 10
done
[ "${COMPLETE:-0}" -ge "$TARGETS" ]
result "Warm-up finishes on $TARGETS hosts with Normal traffic (${COMPLETE:-0} done)" $?

sleep 30
FLOOD_AT="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"
EARLY="$(gw "journalctl -u ddos-stage2 --since '$START' --until '$FLOOD_AT' --no-pager | grep -c 'Victim limit on .* pps for'")"
[ "${EARLY:-1}" -eq 0 ]
result "No victim limit is installed during the Normal only period (${EARLY:-?} installed)" $?

atk "timeout $((FLOOD_SECS + 10)) /usr/local/bin/attack_rand_spoof /root/targets.txt $FLOOD_SECS fixed >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
echo "flood finished, waiting ${LIMIT_WAIT_SECS}s for the limits to expire"
sleep "$LIMIT_WAIT_SECS"

INSTALLED="$(gw "journalctl -u ddos-stage2 --since '$FLOOD_AT' --no-pager | grep -c 'Victim limit on .* pps for'")"
[ "${INSTALLED:-0}" -ge 1 ]
result "The flood makes Stage 2 install a victim limit (${INSTALLED:-0} installed)" $?

DROPPED="$(gw "journalctl -u ddos-stage2 --since '$FLOOD_AT' --no-pager | sed -n 's/.*released after dropping \([0-9]*\) packets.*/\1/p' | awk '{s += \$1} END {print s + 0}'")"
[ "${DROPPED:-0}" -gt 0 ]
result "The limits dropped packets (${DROPPED:-0} in total)" $?

PEAK="$(gw "journalctl -u ddos-stage1 --since '$FLOOD_AT' --no-pager | grep 'Kernel: status' | sed 's/.*ingress=\([0-9]*\) | egress=\([0-9]*\).*/\1 \2/' | sort -rn | head -1")"
python3 -c "import sys; i, e = map(int, sys.argv[1].split()); sys.exit(0 if i > 0 and e < i / 2 else 1)" "${PEAK:-0 0}"
result "Forwarded traffic is cut at the busiest interval (ingress and egress: ${PEAK:-none})" $?

RELEASED="$(gw "journalctl -u ddos-stage2 --since '$FLOOD_AT' --no-pager | grep -c 'Victim limit on .* released'")"
LEFT="$(gw "iptables -S | grep -c flod-victim-limit")"
[ "${RELEASED:-0}" -ge "${INSTALLED:-1}" ] && [ "${LEFT:-1}" -eq 0 ]
result "Every limit is released after it expires (${RELEASED:-0} of ${INSTALLED:-0} released, ${LEFT:-?} rules left)" $?

FALLBACK="$(gw "journalctl -u ddos-stage2 --since '$FLOOD_AT' --no-pager | grep -c 'Aggregate cap fallback'")"
BOUND=$((TARGETS * 6))
[ "${FALLBACK:-999}" -le "$BOUND" ]
result "The per flow fallback stands down under a limit (${FALLBACK:-?} warnings, bound $BOUND)" $?

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
