#!/usr/bin/env bash
# =============================================================================
# validate_firewall_backends.sh: run the same flood against each firewall
# backend in the simulated lab environment and compare the results.
# =============================================================================
#
# One baseline is learned from Normal traffic. Then, for each backend in turn,
# the script selects it, restarts only Stage 2 (the sensor and its baseline stay),
# and runs the identical forged source flood. Each backend is checked for:
#   1. Stage 2 reports it as the enforcing backend.
#   2. The flood makes Stage 2 enforce (a victim limit, rate cap or block).
#   3. The firewall holds an entry for it, seen with its own tool, and the
#      seconds from flood start to the first entry are recorded.
#   4. Forwarded traffic is cut at the busiest interval (egress under half of
#      ingress).
#   5. Once the entries expire, none are left and no victim limit rule remains.
#
# Each backend also runs once against a flush, to prove a flush leaves nothing.
# A comparison table is printed at the end. Sources and the baseline are
# restored on exit.
#
# Usage: bash scripts/validate_firewall_backends.sh [backend,backend,...]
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
LIMIT_WAIT_SECS="${LIMIT_WAIT_SECS:-120}"
TARGETS="${TARGETS:-5}"
BACKENDS="${1:-nftables,iptables-nft,ipset,firewalld,nftables+xdp}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

WORK=/root/firewall_backend_validation
BASELINES=/var/lib/ddos_stage1/baselines.json
CLI="/opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py"
TABLE=()

restore() {
    atk "pkill hping3 2>/dev/null; pkill -f attack_rand_spoof 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill locust 2>/dev/null; true" >/dev/null 2>&1
    gw "if [ -f $WORK/baselines.original ]; then systemctl stop ddos-stage1 ddos-stage2; \
        cp -p $WORK/baselines.original $BASELINES; fi; \
        if [ -f $WORK/choice.original ]; then cp -p $WORK/choice.original /var/lib/flod/firewall_config.json; fi; \
        systemctl start ddos-stage2 ddos-stage1" >/dev/null 2>&1
}
trap restore EXIT

gw "mkdir -p $WORK; cp -p $BASELINES $WORK/baselines.original; \
    cp -p /var/lib/flod/firewall_config.json $WORK/choice.original 2>/dev/null; true" \
    || { echo "could not reach the gateway" >&2; exit 2; }

crowd "pkill locust 2>/dev/null; true" >/dev/null 2>&1
crowd "cd /root && nohup setsid locust -f locust.py --headless -u 100 -r 10 --run-time 7200s > /root/firewall_backend_normal.log 2>&1 < /dev/null &" >/dev/null 2>&1
sleep 3

gw "systemctl stop ddos-stage1 ddos-stage2; rm -f $BASELINES; $CLI flush >/dev/null 2>&1; systemctl start ddos-stage2 ddos-stage1"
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

IFS=',' read -r -a LIST <<< "$BACKENDS"
for backend in "${LIST[@]}"; do
    names="${backend//+/,}"
    echo
    echo "=== $backend ==="
    SINCE="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"
    gw "$CLI select $names >/dev/null && $CLI flush >/dev/null 2>&1; systemctl restart ddos-stage2"
    sleep 12
    LINES="$(gw "journalctl -u ddos-stage2 --since '$SINCE' --no-pager | grep 'Enforcing through'")"
    expected_ok=0
    for name in ${names//,/ }; do
        case "$name" in
            xdp) pattern="through XDP block map" ;;
            ipset) pattern="through ipset with iptables" ;;
            iptables-nft) pattern="through iptables-nft with ipset" ;;
            ufw) pattern="through ufw" ;;
            *) pattern="through $name\." ;;
        esac
        echo "$LINES" | grep -q "$pattern" || expected_ok=1
    done
    total="$(echo "$LINES" | grep -c 'Enforcing through')"
    [ "$expected_ok" -eq 0 ] && [ "$total" -eq "$(echo "$names" | tr ',' '\n' | grep -c .)" ]
    result "$backend: Stage 2 enforces through exactly the selected backends ($total reported)" $?

    # Poll the firewall's own listing during the flood, in the background.
    gw "rm -f $WORK/poll.txt; nohup setsid bash -c 'end=\$((SECONDS + $((FLOOD_SECS + LIMIT_WAIT_SECS)))); t0=\$(date +%s); \
        while [ \$SECONDS -lt \$end ]; do \
            b=\$($CLI count block 2>/dev/null | tail -1); r=\$($CLI count ratelimit 2>/dev/null | tail -1); \
            v=\$(nft list ruleset 2>/dev/null | grep -c flod-victim-limit); \
            l=\$(iptables-legacy -S 2>/dev/null | grep -c flod-victim-limit); \
            echo \"\$((\$(date +%s) - t0)) \${b:-0} \${r:-0} \$((v + l))\" >> $WORK/poll.txt; sleep 2; done' >/dev/null 2>&1 < /dev/null &" >/dev/null 2>&1

    FLOOD_AT="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"
    FLOOD_T0="$(gw 'date +%s')"
    atk "timeout $((FLOOD_SECS + 10)) /usr/local/bin/attack_rand_spoof /root/targets.txt $FLOOD_SECS fixed >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
    echo "flood finished, waiting ${LIMIT_WAIT_SECS}s for entries to expire"
    sleep "$LIMIT_WAIT_SECS"

    ACTIONS="$(gw "journalctl -u ddos-stage2 --since '$FLOOD_AT' --no-pager | grep -c 'Victim limit on .* pps for\|MITIGATION TRIGGERED'")"
    [ "${ACTIONS:-0}" -ge 1 ]
    result "$backend: the flood makes Stage 2 enforce (${ACTIONS:-0} actions logged)" $?

    POLL="$(gw "cat $WORK/poll.txt 2>/dev/null")"
    FIRST="$(echo "$POLL" | awk '($2 + $3 + $4) > 0 {print $1; exit}')"
    PEAK_ENTRIES="$(echo "$POLL" | awk '{s = $2 + $3 + $4; if (s > m) m = s} END {print m + 0}')"
    [ -n "$FIRST" ]
    result "$backend: the firewall's own listing held an entry (first after ${FIRST:-never}s, peak ${PEAK_ENTRIES:-0})" $?

    # Intervals where the flood is at full strength (ingress at least half of the
    # busiest), and the lowest egress share among them: how far the backend cut.
    CUT="$(gw "journalctl -u ddos-stage1 --since '$FLOOD_AT' --no-pager | grep 'Kernel: status' | sed 's/.*ingress=\([0-9]*\) | egress=\([0-9]*\).*/\1 \2/' | awk '{i[NR] = \$1; e[NR] = \$2; if (\$1 > m) m = \$1} END {best = 1; for (n = 1; n <= NR; n++) if (i[n] >= m / 2 && e[n] / i[n] < best) best = e[n] / i[n]; printf \"%.2f\", best}'")"
    python3 -c "import sys; sys.exit(0 if float(sys.argv[1]) < 0.5 else 1)" "${CUT:-1}"
    result "$backend: forwarded traffic is cut (lowest egress share at full flood: ${CUT:-none})" $?

    # A victim limit lasts its duration after the last window that renewed it.
    for _ in $(seq 1 24); do
        LEFT_V="$(gw 'a=$(nft list ruleset 2>/dev/null | grep -c flod-victim-limit); b=$(iptables-legacy -S 2>/dev/null | grep -c flod-victim-limit); c=$(iptables-nft -S 2>/dev/null | grep -c flod-victim-limit); echo $((a + b + c))')"
        [ "${LEFT_V:-1}" -eq 0 ] && break
        sleep 10
    done
    [ "${LEFT_V:-1}" -eq 0 ]
    result "$backend: every victim limit expired and removed its rule (${LEFT_V:-?} left)" $?

    gw "$CLI flush >/dev/null 2>&1"
    LEFT_B="$(gw "$CLI count block | tail -1")"
    LEFT_R="$(gw "$CLI count ratelimit | tail -1")"
    [ "${LEFT_B:-1}" -eq 0 ] && [ "${LEFT_R:-1}" -eq 0 ]
    result "$backend: a flush leaves nothing (blocks ${LEFT_B:-?}, rate caps ${LEFT_R:-?})" $?

    TABLE+=("$backend first=${FIRST:-none}s peak_entries=${PEAK_ENTRIES:-0} lowest_egress_share=${CUT:-none} actions=${ACTIONS:-0}")
done

echo
echo "Comparison (same flood, same baseline):"
printf '  %s\n' "${TABLE[@]}"
echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
