#!/usr/bin/env bash
# =============================================================================
# validate_v15_egress.sh: check that the sensor measures two egress interfaces
# at once and keeps each interface's own reading (V15).
# =============================================================================
# Needs the second victim (lab4) set up by scripts/prepare_benchmark_lab.sh.
# The sensor service is stopped and the sensor is started by hand for each run,
# on a copy of its saved baseline, so the service's own baseline is untouched.
# The attacker floods the first victim (forwarded out of enp3s0), the second
# victim (forwarded out of enp9s0) and both, on each capture backend.
#
# Checks, each PASS or FAIL:
#   1. The kernel backend attaches TC to both egress interfaces.
#   2. The libpcap backend opens both egress interfaces.
#   3. First victim alone, per backend: enp3s0 carries the traffic, enp9s0 stays quiet.
#   4. Second victim alone, per backend: enp9s0 carries the traffic, enp3s0 stays quiet.
#   5. Both together, per backend: each egress interface keeps its own share, at
#      least 100 pps and at least a quarter of the two interfaces' combined rate.
#      The attacker's total output is shared between the two victims, so the
#      check does not compare with the rates measured alone.
#   6. Stage 2 accepts every interface report the sensor sent.
#
# The service is started again when the script ends.
#
# Usage: bash scripts/validate_v15_egress.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, EGRESS1_IFACE, EGRESS2_IFACE, VICTIM2_IP, VICTIM2_PORT,
#   VICTIM_IPS, PHASE_SECS
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
EGRESS1_IFACE="${EGRESS1_IFACE:-enp3s0}"
EGRESS2_IFACE="${EGRESS2_IFACE:-enp9s0}"
VICTIM2_IP="${VICTIM2_IP:-192.168.17.20}"
VICTIM2_PORT="${VICTIM2_PORT:-8080}"
PHASE_SECS="${PHASE_SECS:-25}"
# --victim-ips overrides the deployed --victim-subnet, so every protected address is listed.
VICTIM_IPS="${VICTIM_IPS:-10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,$VICTIM2_IP}"

# These values are placed in remote shell commands, so each is checked first.
for name in "$EGRESS1_IFACE" "$EGRESS2_IFACE"; do
    [[ "$name" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || { echo "invalid interface name: '$name'" >&2; exit 2; }
done
[[ "$VICTIM2_IP" =~ ^[0-9.]+$ && "$VICTIM_IPS" =~ ^[0-9.]+(,[0-9.]+)*$ ]] || { echo "invalid victim address list" >&2; exit 2; }
[[ "$VICTIM2_PORT" =~ ^[0-9]{1,5}$ && "$PHASE_SECS" =~ ^[0-9]{1,4}$ ]] || { echo "VICTIM2_PORT and PHASE_SECS must be whole numbers" >&2; exit 2; }

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

FLUSH='/opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py flush'
restore() { gw "pkill -x ddos_stage1 2>/dev/null; sleep 1; $FLUSH; systemctl start ddos-stage2 ddos-stage1" >/dev/null 2>&1; }
stop_traffic() { atk "pkill hping3 2>/dev/null; pkill -f '[a]ttack_mp' 2>/dev/null; true" >/dev/null 2>&1; }
trap "stop_traffic; restore" EXIT

WORK=/root/v15_egress_validation
MARK="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"

# Stage 2 stays stopped during the run: its blocks would drop the flood before
# it reaches an egress interface and hide the reading this script checks.
gw "rm -rf $WORK; mkdir -p $WORK; systemctl stop ddos-stage1 ddos-stage2; sleep 1; $FLUSH; cp /var/lib/ddos_stage1/baselines.json $WORK/baseline.json" \
    || { echo "could not prepare the gateway" >&2; exit 2; }
# Two private target files, so the phases stay separate whatever /root/targets.txt holds.
atk "echo '${VICTIM2_IP}:${VICTIM2_PORT}' > /root/targets2.txt; grep -v '^${VICTIM2_IP}:' /root/targets.txt > /root/targets1.txt" \
    || { echo "could not write the target files on the attacker" >&2; exit 2; }

flood() {
    atk "timeout $((PHASE_SECS + 5)) /root/attack_mp $1 /root/source.txt $PHASE_SECS >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
}

# run BACKEND PHASE: start the sensor with both egress interfaces, send the
# phase's traffic, stop the sensor. The log is $WORK/BACKEND_PHASE.log.
run() {
    local backend="$1" phase="$2" name="${1}_${2}"
    gw "$FLUSH >/dev/null 2>&1; DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        cp $WORK/baseline.json $WORK/baseline_$name.json
        RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 \
            --egress-interface $EGRESS1_IFACE --egress-interface $EGRESS2_IFACE \
            --victim-ips $VICTIM_IPS \$DEPLOY \$TUNING --capture-mode $backend \
            --baseline-path $WORK/baseline_$name.json --baseline-ttl-secs 2592000 \
            > $WORK/$name.log 2>&1 &
        sleep 8"
    stop_traffic
    case "$phase" in
        D) flood /root/targets1.txt ;;
        E) flood /root/targets2.txt ;;
        F) flood /root/targets1.txt & flood /root/targets2.txt; wait ;;
    esac
    gw "sleep 3; pkill -x ddos_stage1; sleep 2"
}

for backend in kernel pcap; do
    for phase in D E F; do
        run "$backend" "$phase"
    done
done

ANALYSIS=$(cat <<'EOF'
import re, sys, json, statistics
UP = re.compile(r"Interface readings: (.*)")
ITEM = re.compile(r"(\S+) (ingress|egress) ([0-9.]+) pps")

def egress_medians(path, names):
    rows = []
    for line in open(path, errors="replace"):
        m = UP.search(line)
        if m:
            rows.append({n: float(r) for n, s, r in ITEM.findall(m.group(1)) if s == "egress"})
    totals = [sum(r.values()) for r in rows]
    if not totals or max(totals) <= 0:
        return {n: 0.0 for n in names}
    busy = [r for r, t in zip(rows, totals) if t >= 0.1 * max(totals)]
    return {n: statistics.median(r.get(n, 0.0) for r in busy) for n in names}

d, e1, e2 = sys.argv[1], sys.argv[2], sys.argv[3]
res = {}
for backend in ("kernel", "pcap"):
    for phase in "DEF":
        name = backend + "_" + phase
        res[name] = egress_medians(d + "/" + name + ".log", (e1, e2))
ktext = open(d + "/kernel_D.log", errors="replace").read()
ptext = open(d + "/pcap_D.log", errors="replace").read()
res["kernel_both_attached"] = ("TC attached to '" + e1 + "'") in ktext and ("TC attached to '" + e2 + "'") in ktext
res["pcap_both_opened"] = ("egress=" + e1 + "," + e2) in ptext
print(json.dumps(res))
EOF
)

OUT="$(gw "python3 -I - $WORK $EGRESS1_IFACE $EGRESS2_IFACE" <<<"$ANALYSIS")"
echo "$OUT"

check() {
    python3 -I -c 'import json, sys; r = json.loads(sys.argv[1]); sys.exit(0 if eval(sys.argv[2]) else 1)' "$OUT" "$1"
    CHECK_RC=$?
    return "$CHECK_RC"
}
# show returns the last check's status so "$?" still holds it after a $(show ...) in the same line.
show() { python3 -I -c 'import json, sys; r = json.loads(sys.argv[1]); print(eval(sys.argv[2]))' "$OUT" "$1"; return "${CHECK_RC:-0}"; }

check 'r["kernel_both_attached"]'
result "The kernel backend attaches TC to both egress interfaces" "$?"
check 'r["pcap_both_opened"]'
result "The libpcap backend opens both egress interfaces" "$?"

for backend in kernel pcap; do
    check "r['${backend}_D']['$EGRESS1_IFACE'] >= 100 and r['${backend}_D']['$EGRESS2_IFACE'] < 0.1 * r['${backend}_D']['$EGRESS1_IFACE']"
    result "First victim alone, $backend: $EGRESS1_IFACE carries the traffic, $EGRESS2_IFACE stays quiet ($(show "r['${backend}_D']"))" "$?"
done
for backend in kernel pcap; do
    check "r['${backend}_E']['$EGRESS2_IFACE'] >= 100 and r['${backend}_E']['$EGRESS1_IFACE'] < 0.1 * r['${backend}_E']['$EGRESS2_IFACE']"
    result "Second victim alone, $backend: $EGRESS2_IFACE carries the traffic, $EGRESS1_IFACE stays quiet ($(show "r['${backend}_E']"))" "$?"
done
for backend in kernel pcap; do
    check "min(r['${backend}_F']['$EGRESS1_IFACE'], r['${backend}_F']['$EGRESS2_IFACE']) >= 100 and min(r['${backend}_F']['$EGRESS1_IFACE'], r['${backend}_F']['$EGRESS2_IFACE']) >= 0.25 * (r['${backend}_F']['$EGRESS1_IFACE'] + r['${backend}_F']['$EGRESS2_IFACE'])"
    result "Both victims together, $backend: each egress interface keeps its own share ($(show "r['${backend}_F']"))" "$?"
done

restore
sleep 8
refused="$(gw "journalctl -u ddos-stage2 --since '$MARK' --no-pager 2>/dev/null | grep -ci 'ignored an interface report\|closing the sensor connection'" || true)"
[ "${refused:-0}" -eq 0 ]
result "Stage 2 accepts the interface reports (refused in its log: ${refused:-0})" "$?"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 9 ]
