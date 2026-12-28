#!/usr/bin/env bash
# =============================================================================
# validate_v15_interfaces.sh: check that the sensor captures two ingress
# interfaces at once, keeps each interface's own reading, and merges them (V15).
# =============================================================================
#
# The gateway's sensor service is stopped, and the sensor is started by hand
# with --interface enp2s0 --interface enp8s0 --egress-interface enp3s0 against
# a copy of its saved baseline. The attacker VM sits behind enp2s0 (lab1) and
# the crowd VM behind enp8s0 (lab3). For each capture backend, three phases:
#   A. the attacker floods alone,
#   B. the crowd generates Normal traffic alone,
#   C. both at the same time.
#
# Checks, each PASS or FAIL:
#   1. The kernel backend attaches XDP to both ingress interfaces.
#   2. The libpcap backend opens both ingress interfaces.
#   3 and 4. Phase A on each backend: enp2s0 carries the flood and enp8s0
#      stays under a tenth of it.
#   5 and 6. Phase B on each backend: the reverse.
#   7 and 8. Phase C on each backend: both interfaces carry at least half of
#      what each carried alone.
#   9 and 10. Phase C on each backend: the merged windows read about the sum of
#      phases A and B (within 40 percent).
#   11. Stage 2 accepts the interface reports (no refused report in its log).
#
# The service is started again when the script ends.
#
# Usage: bash scripts/validate_v15_interfaces.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY, PHASE_SECS
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
PHASE_SECS="${PHASE_SECS:-25}"
[[ "$PHASE_SECS" =~ ^[0-9]{1,4}$ ]] || { echo "PHASE_SECS must be a whole number" >&2; exit 2; }

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

restore() { gw 'pkill -x ddos_stage1 2>/dev/null; sleep 1; systemctl start ddos-stage1' >/dev/null 2>&1; }
stop_traffic() {
    atk "pkill hping3 2>/dev/null; pkill -f '[a]ttack_mp' 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
}
trap "stop_traffic; restore" EXIT

WORK=/root/v15_validation
MARK="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"

gw "rm -rf $WORK; mkdir -p $WORK; systemctl stop ddos-stage1; sleep 1; cp /var/lib/ddos_stage1/baselines.json $WORK/baseline.json" \
    || { echo "could not prepare the gateway" >&2; exit 2; }

flood_traffic() {
    atk "timeout $((PHASE_SECS + 5)) /root/attack_mp /root/targets.txt /root/source.txt $PHASE_SECS >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
}
crowd_traffic() {
    crowd "cd /root && SOURCE_IPS_FILE=/root/source_lab3.txt timeout $((PHASE_SECS + 5)) locust -f locust.py --headless -u 100 -r 10 --run-time ${PHASE_SECS}s >/root/v15_crowd.log 2>&1; pkill -f '[l]ocust' 2>/dev/null; true"
}

# run BACKEND PHASE: start the sensor on both ingress interfaces, send the phase's
# traffic, stop the sensor. The log is $WORK/BACKEND_PHASE.log.
run() {
    local backend="$1" phase="$2" name="${1}_${2}"
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        cp $WORK/baseline.json $WORK/baseline_$name.json
        RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
            --egress-interface enp3s0 \$DEPLOY \$TUNING --capture-mode $backend \
            --baseline-path $WORK/baseline_$name.json --baseline-ttl-secs 2592000 \
            > $WORK/$name.log 2>&1 &
        sleep 8"
    stop_traffic
    case "$phase" in
        A) flood_traffic ;;
        B) crowd_traffic ;;
        C) crowd_traffic & flood_traffic; wait ;;
    esac
    gw "sleep 3; pkill -x ddos_stage1; sleep 2"
}

for backend in kernel pcap; do
    for phase in A B C; do
        run "$backend" "$phase"
    done
done

ANALYSIS=$(cat <<'EOF'
import re, sys, json, statistics
UP = re.compile(r"Interface readings: (.*)")
ITEM = re.compile(r"(\S+) (ingress|egress) ([0-9.]+) pps")
WIN = re.compile(r"^\[(\S{19})\S* .*Window #\d+\[victim=[^\]]+\]: r=([0-9.]+) pps")

def interface_medians(path):
    rows = []
    for line in open(path, errors="replace"):
        m = UP.search(line)
        if not m:
            continue
        rows.append({n: float(r) for n, s, r in ITEM.findall(m.group(1)) if s == "ingress"})
    totals = [sum(r.values()) for r in rows]
    if not totals or max(totals) <= 0:
        return {"enp2s0": 0.0, "enp8s0": 0.0}
    busy = [r for r, t in zip(rows, totals) if t >= 0.1 * max(totals)]
    return {n: statistics.median(r.get(n, 0.0) for r in busy) for n in ("enp2s0", "enp8s0")}

def merged_median(path):
    buckets = {}
    for line in open(path, errors="replace"):
        m = WIN.search(line)
        if m:
            buckets[m.group(1)] = buckets.get(m.group(1), 0.0) + float(m.group(2))
    vals = list(buckets.values())
    if not vals or max(vals) <= 0:
        return 0.0
    return statistics.median(v for v in vals if v >= 0.1 * max(vals))

d = sys.argv[1]
res = {}
for backend in ("kernel", "pcap"):
    for phase in "ABC":
        name = backend + "_" + phase
        res[name] = interface_medians(d + "/" + name + ".log")
        res[name + "_merged"] = merged_median(d + "/" + name + ".log")
ktext = open(d + "/kernel_A.log", errors="replace").read()
ptext = open(d + "/pcap_A.log", errors="replace").read()
res["kernel_both_attached"] = "XDP attached to 'enp2s0'" in ktext and "XDP attached to 'enp8s0'" in ktext
res["pcap_both_opened"] = "ingress=enp2s0,enp8s0" in ptext
print(json.dumps(res))
EOF
)

OUT="$(gw "python3 -I - $WORK" <<<"$ANALYSIS")"
echo "$OUT"

check() {
    # check EXPRESSION: evaluate against the analysis output.
    python3 -I -c 'import json, sys; r = json.loads(sys.argv[1]); sys.exit(0 if eval(sys.argv[2]) else 1)' "$OUT" "$1"
    CHECK_RC=$?
    return "$CHECK_RC"
}
# show returns the last check's status so "$?" still holds it after a $(show ...) in the same line.
show() { python3 -I -c 'import json, sys; r = json.loads(sys.argv[1]); print(eval(sys.argv[2]))' "$OUT" "$1"; return "${CHECK_RC:-0}"; }

check 'r["kernel_both_attached"]'
result "The kernel backend attaches XDP to both ingress interfaces" "$?"
check 'r["pcap_both_opened"]'
result "The libpcap backend opens both ingress interfaces" "$?"

for backend in kernel pcap; do
    check "r['${backend}_A']['enp2s0'] >= 100 and r['${backend}_A']['enp8s0'] < 0.1 * r['${backend}_A']['enp2s0']"
    result "Attacker alone, $backend: enp2s0 carries the flood, enp8s0 stays quiet ($(show "r['${backend}_A']"))" "$?"
done
for backend in kernel pcap; do
    check "r['${backend}_B']['enp8s0'] >= 5 and r['${backend}_B']['enp2s0'] < 0.1 * r['${backend}_B']['enp8s0']"
    result "Crowd alone, $backend: enp8s0 carries the traffic, enp2s0 stays quiet ($(show "r['${backend}_B']"))" "$?"
done
for backend in kernel pcap; do
    check "r['${backend}_C']['enp2s0'] >= 0.5 * r['${backend}_A']['enp2s0'] and r['${backend}_C']['enp8s0'] >= 0.5 * r['${backend}_B']['enp8s0']"
    result "Both together, $backend: each interface keeps its own share ($(show "r['${backend}_C']"))" "$?"
done
for backend in kernel pcap; do
    check "0.6 * (r['${backend}_A_merged'] + r['${backend}_B_merged']) <= r['${backend}_C_merged'] <= 1.4 * (r['${backend}_A_merged'] + r['${backend}_B_merged'])"
    result "Both together, $backend: the merged windows read the sum of the two phases (A $(show "r['${backend}_A_merged']"), B $(show "r['${backend}_B_merged']"), C $(show "r['${backend}_C_merged']") pps)" "$?"
done

restore
sleep 8
refused="$(gw "journalctl -u ddos-stage2 --since '$MARK' --no-pager 2>/dev/null | grep -ci 'ignored an interface report\|closing the sensor connection'" || true)"
[ "${refused:-0}" -eq 0 ]
result "Stage 2 accepts the interface reports (refused in its log: ${refused:-0})" "$?"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 11 ]
