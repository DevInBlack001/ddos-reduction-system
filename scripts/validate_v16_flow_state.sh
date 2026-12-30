#!/usr/bin/env bash
# =============================================================================
# validate_v16_flow_state.sh: check that the connection and flow state values
# respond to the V16 traffic shapes, on both capture backends.
# =============================================================================
#
# For each backend and each scenario the script stops the services, starts an
# ad hoc sensor that writes a training CSV, runs Normal traffic through warm-up,
# then runs one scenario from the crowd host for SCENARIO_SECS. The CSV label
# is 0 during the Normal period and 1 during the scenario, so the two phases
# can be compared. The saved baseline and the services are put back at the end.
#
# Checks per backend and scenario, each PASS or FAIL (thresholds are starting
# points, not proven values, and can be set in the environment):
#   flow_hold          flow_persistence median at least PERSIST_MIN and
#                      flow_long_lived_share median at least LONG_MIN
#   udp_pseudo_flows   flow_density median at least DENSITY_MIN and
#                      flow_persistence median at most PERSIST_MAX_NEW
#   syn_trickle        syn_ratio median at least SYN_FACTOR times the Normal
#                      period's median, and at least SYN_MIN
#   keepalive_clients  flow_long_lived_share median at least LONG_MIN
# Then, per scenario, the two backends' flow_persistence medians must lie within
# BACKEND_TOLERANCE of each other.
#
# Usage: bash scripts/validate_v16_flow_state.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, CROWD_HOST,
#   CROWD_SSH_KEY, MODES, SCENARIOS, SCENARIO_SECS, WARMUP_SECS, PERSIST_MIN,
#   LONG_MIN, DENSITY_MIN, PERSIST_MAX_NEW, SYN_MIN, SYN_FACTOR,
#   BACKEND_TOLERANCE, VICTIM_TARGET
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
MODES="${MODES:-kernel pcap}"
SCENARIOS="${SCENARIOS:-flow_hold udp_pseudo_flows syn_trickle keepalive_clients}"
SCENARIO_SECS="${SCENARIO_SECS:-240}"
WARMUP_SECS="${WARMUP_SECS:-260}"
PERSIST_MIN="${PERSIST_MIN:-0.7}"
LONG_MIN="${LONG_MIN:-0.3}"
DENSITY_MIN="${DENSITY_MIN:-0.5}"
PERSIST_MAX_NEW="${PERSIST_MAX_NEW:-0.3}"
SYN_MIN="${SYN_MIN:-0.1}"
SYN_FACTOR="${SYN_FACTOR:-2}"
BACKEND_TOLERANCE="${BACKEND_TOLERANCE:-0.25}"
VICTIM_TARGET="${VICTIM_TARGET:-192.168.17.10:80}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

WORK=/root/v16_flow_validation
LOCAL="$(mktemp -d /tmp/v16_flow_state.XXXXXX)"
BASELINES=/var/lib/ddos_stage1/baselines.json

stop_generators() {
    crowd "pkill -9 -f '[f]low_hold'; pkill -9 -f '[u]dp_pseudo_flows'; pkill -9 -f '[s]yn_trickle'; pkill -9 -f '[k]eepalive_clients'; pkill -9 -f normal_mix; true" >/dev/null 2>&1
}
restore() {
    stop_generators
    gw "pkill -x ddos_stage1 2>/dev/null; \
        if [ -f $WORK/baselines.original ]; then cp -p $WORK/baselines.original $BASELINES; fi; \
        systemctl start ddos-stage2 ddos-stage1" >/dev/null 2>&1
}
trap restore EXIT

gw "mkdir -p $WORK; cp -p $BASELINES $WORK/baselines.original" \
    || { echo "could not reach the gateway" >&2; exit 2; }

for SCENARIO in $SCENARIOS; do
    case "$SCENARIO" in
        flow_hold)         ARGS="/tmp/fc_source_ips.txt $SCENARIO_SECS 200" ;;
        udp_pseudo_flows)  ARGS="/tmp/fc_source_ips.txt $SCENARIO_SECS 60" ;;
        syn_trickle)       ARGS="/tmp/fc_source_ips.txt $SCENARIO_SECS 40" ;;
        keepalive_clients) ARGS="/tmp/normal_source_ips.txt $SCENARIO_SECS 30" ;;
        *) echo "unknown scenario $SCENARIO" >&2; exit 2 ;;
    esac
    scp -q -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$REPO/traffic-gen/scenarios/$SCENARIO" "$CROWD_HOST:/usr/local/bin/$SCENARIO" \
        && crowd "chmod +x /usr/local/bin/$SCENARIO; echo '$VICTIM_TARGET' > /tmp/targets.txt" \
        || { echo "could not push $SCENARIO to the crowd host" >&2; exit 2; }

    for MODE in $MODES; do
        echo
        echo "=== $SCENARIO on the $MODE backend ==="
        CSV="$WORK/${SCENARIO}_${MODE}.csv"
        gw "systemctl stop ddos-stage1 ddos-stage2; pkill -x ddos_stage1 2>/dev/null; sleep 1; \
            rm -f $BASELINES $CSV; \
            nohup /usr/local/bin/ddos_stage1 --interface \$(ip -4 route show default | awk '{print \$5; exit}') \
              --victim-ips ${VICTIM_TARGET%%:*} --label 0 --train-csv $CSV \
              --capture-mode $MODE >/root/v16_flow_sensor.log 2>&1 &"
        sleep 2
        crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 400 2 >/root/v16_normal.log 2>&1 &"
        sleep "$WARMUP_SECS"
        sleep 60
        gw "echo 1 > /run/ddos_stage1/train_label"
        crowd "nohup /usr/local/bin/$SCENARIO /tmp/targets.txt $ARGS >/root/v16_scenario.log 2>&1 &"
        sleep "$SCENARIO_SECS"
        gw "echo 0 > /run/ddos_stage1/train_label"
        stop_generators
        gw "pkill -x ddos_stage1 2>/dev/null; true"
        scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST:$CSV" "$LOCAL/${SCENARIO}_${MODE}.csv" \
            || { result "[$MODE] $SCENARIO capture file was copied" 1; continue; }

        python3 -I - "$LOCAL/${SCENARIO}_${MODE}.csv" "$SCENARIO" "$MODE" "$LOCAL/${SCENARIO}_${MODE}.json" \
            "$PERSIST_MIN" "$LONG_MIN" "$DENSITY_MIN" "$PERSIST_MAX_NEW" "$SYN_MIN" "$SYN_FACTOR" <<'EOF'
import csv, json, statistics, sys
path, scenario, mode, out = sys.argv[1:5]
persist_min, long_min, density_min, persist_max_new, syn_min, syn_factor = map(float, sys.argv[5:11])
rows = list(csv.DictReader(open(path)))
need = ["syn_ratio", "teardown_ratio", "flow_count", "flow_density", "flow_persistence", "flow_long_lived_share"]
if not rows or any(c not in rows[0] for c in need):
    print("FAIL  [%s] %s capture has the flow state columns" % (mode, scenario))
    sys.exit(1)
def med(label, col):
    v = [float(r[col]) for r in rows if r["label"] == label and float(r["flow_count"]) > 0]
    return statistics.median(v) if v else 0.0
normal = {c: med("0", c) for c in need}
phase = {c: med("1", c) for c in need}
json.dump({"normal": normal, "scenario": phase}, open(out, "w"))
print("      normal   %s" % {k: round(v, 3) for k, v in normal.items()})
print("      scenario %s" % {k: round(v, 3) for k, v in phase.items()})
if scenario == "flow_hold":
    ok = phase["flow_persistence"] >= persist_min and phase["flow_long_lived_share"] >= long_min
elif scenario == "udp_pseudo_flows":
    ok = phase["flow_density"] >= density_min and phase["flow_persistence"] <= persist_max_new
elif scenario == "syn_trickle":
    ok = phase["syn_ratio"] >= syn_min and phase["syn_ratio"] >= syn_factor * max(normal["syn_ratio"], 1e-6)
else:
    ok = phase["flow_long_lived_share"] >= long_min
print("%s  [%s] %s moves the flow state values as designed" % ("PASS" if ok else "FAIL", mode, scenario))
sys.exit(0 if ok else 1)
EOF
        rc=$?
        if [ "$rc" -eq 0 ]; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
        gw "systemctl start ddos-stage2 ddos-stage1" >/dev/null 2>&1
    done

    if [ -f "$LOCAL/${SCENARIO}_kernel.json" ] && [ -f "$LOCAL/${SCENARIO}_pcap.json" ]; then
        python3 -I - "$LOCAL/${SCENARIO}_kernel.json" "$LOCAL/${SCENARIO}_pcap.json" "$BACKEND_TOLERANCE" <<'EOF'
import json, sys
a = json.load(open(sys.argv[1]))["scenario"]["flow_persistence"]
b = json.load(open(sys.argv[2]))["scenario"]["flow_persistence"]
sys.exit(0 if abs(a - b) <= float(sys.argv[3]) else 1)
EOF
        result "[$SCENARIO] kernel and pcap flow_persistence medians agree within $BACKEND_TOLERANCE" $?
    fi
done

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
