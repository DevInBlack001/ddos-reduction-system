#!/usr/bin/env bash
# =============================================================================
# validate_v15_counts.sh: check the sensor's per interface packet counts and
# receive loss against the gateway's own NIC counters (V15).
# =============================================================================
# The sensor service is stopped, and the sensor is started by hand for each run
# on a copy of its saved baseline. While the attacker floods both victims, a
# sampler on the gateway records the NIC receive counter of the ingress
# interface and the transmit counters of both egress interfaces every half
# second. The sensor's cumulative packet counts (its "Interface readings" log
# line) are compared with the NIC counters over the same time span.
#
# Runs: kernel backend, libpcap backend, libpcap backend with a small capture
# buffer (SMALL_BUFFER_KIB, 4 by default) that forces real drops.
#
# Checks, each PASS or FAIL:
#   1. Kernel backend: ingress and each egress interface count within 10% of the NIC.
#   2. libpcap backend: the same.
#   3. Kernel backend: the ingress and egress loss comes from the NIC counters
#      (reported, under 1%).
#   4. libpcap backend: egress loss is reported and under 1%.
#   5. libpcap with the small buffer: real drops occurred (the sensor counted
#      under 99.5% of the NIC's packets) and the reported ingress loss is above 0.5%.
#   6. libpcap with the small buffer: the reported loss is within 0.05 of the
#      shortfall between the NIC count and the sensor count.
#   7. Stage 2 accepts the interface reports.
#   8. Kernel backend with the attacker's sources in the XDP block map: the NIC's
#      drop counter takes over 10% of the packets (the program's own drops), and
#      the reported ingress loss stays under 2%, because those drops are not loss.
#
# Stage 2 stays stopped during the runs and its blocks are cleared first, so
# enforcement cannot drop the flood before it reaches an egress interface.
# The service is started again when the script ends.
#
# Usage: bash scripts/validate_v15_counts.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, INGRESS_IFACE, EGRESS1_IFACE, EGRESS2_IFACE, VICTIM_IPS,
#   PHASE_SECS
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
INGRESS_IFACE="${INGRESS_IFACE:-enp2s0}"
EGRESS1_IFACE="${EGRESS1_IFACE:-enp3s0}"
EGRESS2_IFACE="${EGRESS2_IFACE:-enp9s0}"
VICTIM_IPS="${VICTIM_IPS:-10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,192.168.17.20}"
PHASE_SECS="${PHASE_SECS:-30}"
# A small capture buffer makes the kernel drop packets under the flood.
SMALL_BUFFER_KIB="${SMALL_BUFFER_KIB:-4}"

# These values are placed in remote shell commands, so each is checked first.
for name in "$INGRESS_IFACE" "$EGRESS1_IFACE" "$EGRESS2_IFACE"; do
    [[ "$name" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || { echo "invalid interface name: '$name'" >&2; exit 2; }
done
[[ "$VICTIM_IPS" =~ ^[0-9.]+(,[0-9.]+)*$ ]] || { echo "invalid VICTIM_IPS: '$VICTIM_IPS'" >&2; exit 2; }
[[ "$PHASE_SECS" =~ ^[0-9]{1,4}$ && "$SMALL_BUFFER_KIB" =~ ^[0-9]{1,6}$ ]] || { echo "PHASE_SECS and SMALL_BUFFER_KIB must be whole numbers" >&2; exit 2; }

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

WORK=/root/v15_counts_validation
MARK="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"

gw "rm -rf $WORK; mkdir -p $WORK; systemctl stop ddos-stage1 ddos-stage2; sleep 1; $FLUSH >/dev/null 2>&1; cp /var/lib/ddos_stage1/baselines.json $WORK/baseline.json" \
    || { echo "could not prepare the gateway" >&2; exit 2; }

# run NAME BACKEND EXTRA_SENSOR_FLAGS: start the sensor, flood, stop the sensor.
# The NIC counters are sampled in $WORK/NAME.nic as: epoch rx tx1 tx2 rx_dropped.
# A fourth argument "block" writes the attacker's source addresses into the XDP
# block map once the sensor has loaded, so the XDP program drops packets on purpose.
BLOCK_PY=$'import sys, firewall_env\nfirewall_env.apply("/opt/flod/stage2/firewall_cli.py")\nimport firewall\nfrom firewall_base import KIND_BLOCK\nfirewall.manager.adopt()\nprint("blocked", firewall.manager.add(KIND_BLOCK, sys.argv[1:], 300))\n'
block_sources() {
    local ips
    ips="$(atk 'cat /root/source.txt' | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' | tr '\n' ' ')"
    [ -n "$ips" ] || { echo "no source addresses on the attacker" >&2; return 1; }
    # The service unit pins the sensor's block map after it starts; a sensor started by hand needs the same step.
    gw "/usr/local/lib/ddos_stage1/pin-block-map.sh" || { echo "could not pin the block map" >&2; return 1; }
    gw "cat > $WORK/block.py" <<<"$BLOCK_PY"
    gw "cd /opt/flod/stage2 && PYTHONPATH=/opt/flod/stage2 venv/bin/python $WORK/block.py $ips"
}
run() {
    local name="$1" backend="$2" extra="$3" block="${4:-}"
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        cp $WORK/baseline.json $WORK/baseline_$name.json
        RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface $INGRESS_IFACE \
            --egress-interface $EGRESS1_IFACE --egress-interface $EGRESS2_IFACE \
            --victim-ips $VICTIM_IPS \$DEPLOY \$TUNING --capture-mode $backend $extra \
            --baseline-path $WORK/baseline_$name.json --baseline-ttl-secs 2592000 \
            > $WORK/$name.log 2>&1 &
        sleep 8
        nohup bash -c 'while :; do echo \"\$(date +%s.%N) \$(cat /sys/class/net/$INGRESS_IFACE/statistics/rx_packets) \$(cat /sys/class/net/$EGRESS1_IFACE/statistics/tx_packets) \$(cat /sys/class/net/$EGRESS2_IFACE/statistics/tx_packets) \$(cat /sys/class/net/$INGRESS_IFACE/statistics/rx_dropped)\"; sleep 0.5; done' \
            > $WORK/$name.nic 2>/dev/null &
        echo \$! > $WORK/$name.nic.pid"
    stop_traffic
    [ -n "$block" ] && block_sources
    atk "timeout $((PHASE_SECS + 5)) /root/attack_mp /root/targets.txt /root/source.txt $PHASE_SECS >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
    gw "sleep 3; kill \$(cat $WORK/$name.nic.pid) 2>/dev/null; pkill -x ddos_stage1; sleep 2"
    [ -n "$block" ] && gw "$FLUSH" >/dev/null 2>&1
    return 0
}

run kernel kernel ""
run pcap pcap ""
run small pcap "--pcap-buffer-kib $SMALL_BUFFER_KIB"
run enforced kernel "" block

ANALYSIS=$(cat <<'EOF'
import re, sys, json, datetime
d, ingress, e1, e2 = sys.argv[1:5]
LINE = re.compile(r"^\[(\S+?)Z .*Interface readings: (.*)")
ITEM = re.compile(r"(\S+) (ingress|egress) ([0-9.]+) pps \((\d+) packets, loss (\S+?)\)")

def read_sensor(path):
    rows = []
    for line in open(path, errors="replace"):
        m = LINE.search(line)
        if not m:
            continue
        t = datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=datetime.timezone.utc).timestamp()
        items = {n: (int(p), None if l == "unknown" else float(l), float(r))
                 for n, s, r, p, l in ITEM.findall(m.group(2))}
        rows.append((t, items))
    return rows

def read_nic(path):
    out = []
    for line in open(path):
        f = line.split()
        if len(f) in (4, 5):
            out.append((float(f[0]), int(f[1]), int(f[2]), int(f[3]), int(f[4]) if len(f) == 5 else 0))
    return out

def nic_at(nic, t, col):
    for (t0, *a), (t1, *b) in zip(nic, nic[1:]):
        if t0 <= t <= t1:
            return a[col] + (b[col] - a[col]) * (t - t0) / (t1 - t0 or 1)
    return None

def mean_loss(rows, iface):
    """Mean reported loss over the reports in the busy span, or None."""
    vals = [r[1][iface][1] for r in rows if iface in r[1] and r[1][iface][1] is not None]
    return sum(vals) / len(vals) if vals else None

res = {}
for name in ("kernel", "pcap", "small", "enforced"):
    rows = read_sensor(d + "/" + name + ".log")
    nic = read_nic(d + "/" + name + ".nic")
    # The busy span: the reports where the ingress rate is at least a tenth of its peak.
    peak = max((r[1].get(ingress, (0, None, 0.0))[2] for r in rows), default=0.0)
    moving = [r for r in rows if peak > 0 and r[1].get(ingress, (0, None, 0.0))[2] >= 0.1 * peak]
    if len(moving) < 3 or len(nic) < 4:
        res[name] = None
        continue
    first, last = moving[0], moving[-1]
    out = {}
    for col, iface in ((0, ingress), (1, e1), (2, e2)):
        sensor = last[1][iface][0] - first[1][iface][0]
        a, b = nic_at(nic, first[0], col), nic_at(nic, last[0], col)
        real = None if a is None or b is None else b - a
        out[iface] = {"sensor": sensor, "nic": real,
                      "ratio": None if not real else sensor / real,
                      "loss": mean_loss(moving, iface)}
    # Share of the ingress NIC's packets that its own drop counter took, which
    # includes the XDP program's deliberate drops.
    a, b = nic_at(nic, first[0], 3), nic_at(nic, last[0], 3)
    ra, rb = nic_at(nic, first[0], 0), nic_at(nic, last[0], 0)
    if None not in (a, b, ra, rb) and (rb - ra) + (b - a) > 0:
        out[ingress]["nic_drop_share"] = (b - a) / ((rb - ra) + (b - a))
    res[name] = out
ktext = open(d + "/kernel.log", errors="replace").read()
res["kernel_egress_loss_reported"] = all(
    res["kernel"] and res["kernel"][i]["loss"] is not None for i in (e1, e2)) if res.get("kernel") else False
print(json.dumps(res))
EOF
)

OUT="$(gw "python3 -I - $WORK $INGRESS_IFACE $EGRESS1_IFACE $EGRESS2_IFACE" <<<"$ANALYSIS")"
echo "$OUT"

check() {
    python3 -I -c 'import json, sys; r = json.loads(sys.argv[1]); sys.exit(0 if eval(sys.argv[2]) else 1)' "$OUT" "$1"
    CHECK_RC=$?
    return "$CHECK_RC"
}

within() { echo "all(r['$1'] and r['$1'][i]['ratio'] is not None and 0.90 <= r['$1'][i]['ratio'] <= 1.10 for i in ('$INGRESS_IFACE', '$EGRESS1_IFACE', '$EGRESS2_IFACE'))"; }

check "$(within kernel)"
result "Kernel backend: the ingress and both egress counts are within 10% of the NIC counters" "$?"
check "$(within pcap)"
result "libpcap backend: the ingress and both egress counts are within 10% of the NIC counters" "$?"
check "r['kernel'] and all(r['kernel'][i]['loss'] is not None and r['kernel'][i]['loss'] < 0.01 for i in ('$INGRESS_IFACE', '$EGRESS1_IFACE', '$EGRESS2_IFACE'))"
result "Kernel backend: loss is reported from the NIC counters on every interface and is under 1%" "$?"
check "r['pcap'] and all(r['pcap'][i]['loss'] is not None and r['pcap'][i]['loss'] < 0.01 for i in ('$EGRESS1_IFACE', '$EGRESS2_IFACE'))"
result "libpcap backend: egress loss is reported and is under 1%" "$?"
check "r['small'] and r['small']['$INGRESS_IFACE']['loss'] is not None and r['small']['$INGRESS_IFACE']['loss'] > 0.005 and r['small']['$INGRESS_IFACE']['ratio'] is not None and r['small']['$INGRESS_IFACE']['ratio'] < 0.995"
result "libpcap with a small buffer: real drops occurred and the reported ingress loss is above 0.5%" "$?"
check "r['small'] and r['small']['$INGRESS_IFACE']['loss'] is not None and r['small']['$INGRESS_IFACE']['ratio'] is not None and abs(r['small']['$INGRESS_IFACE']['loss'] - (1 - r['small']['$INGRESS_IFACE']['ratio'])) < 0.05"
result "libpcap with a small buffer: the reported loss is within 0.05 of the real shortfall" "$?"
check "r['enforced'] and r['enforced']['$INGRESS_IFACE'].get('nic_drop_share', 0) > 0.10 and r['enforced']['$INGRESS_IFACE']['loss'] is not None and r['enforced']['$INGRESS_IFACE']['loss'] < 0.02"
result "Kernel backend with blocking on: the NIC drop counter took over 10% of the packets (the program's own drops) and the reported ingress loss is under 2%" "$?"

restore
sleep 8
refused="$(gw "journalctl -u ddos-stage2 --since '$MARK' --no-pager 2>/dev/null | grep -ci 'ignored an interface report\|closing the sensor connection'" || true)"
[ "${refused:-0}" -eq 0 ]
result "Stage 2 accepts the interface reports (refused in its log: ${refused:-0})" "$?"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 8 ]
