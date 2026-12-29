#!/usr/bin/env bash
# =============================================================================
# validate_empty_windows.sh: check that idle periods do not drag the entropy
# baseline down (2.8.2).
# =============================================================================
#
# An empty window reads entropy 0.0. Before 2.8.2 it was fed into the entropy
# baseline after warm-up and it kept the cooldown armed, so a quiet period pulled
# the baseline mean down and widened its spread. This test starts a sensor, runs
# legitimate traffic until the warm-up is over, then stops all traffic and leaves
# the sensor idle. It reads the sensor's own debug log.
#
# Checks, each PASS or FAIL:
#   1. At least one protected host finished its warm-up.
#   2. For every host with a finished warm-up, the entropy baseline mean fell by at
#      most MAX_MEAN_DROP during the idle period.
#   3. The cooldown of every such host is 0 at the end of the idle period.
#   4. The entropy spread of every such host grew by at most MAX_SIGMA_GROWTH.
#   5. The entropy baseline mean of every such host is at least MIN_MEAN at the end,
#      so empty windows in the warm-up did not drag it down.
#
# Usage: bash scripts/validate_empty_windows.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY, WARM_SECS, IDLE_SECS,
#   MAX_MEAN_DROP, MAX_SIGMA_GROWTH, MIN_MEAN
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
WARM_SECS="${WARM_SECS:-600}"
IDLE_SECS="${IDLE_SECS:-420}"
MAX_MEAN_DROP="${MAX_MEAN_DROP:-0.05}"
MAX_SIGMA_GROWTH="${MAX_SIGMA_GROWTH:-0.05}"
MIN_MEAN="${MIN_MEAN:-0.80}"
for v in WARM_SECS IDLE_SECS; do
    [[ "${!v}" =~ ^[0-9]{1,5}$ ]] || { echo "$v must be a whole number" >&2; exit 2; }
done
for v in MAX_MEAN_DROP MAX_SIGMA_GROWTH MIN_MEAN; do
    [[ "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "$v must be a number" >&2; exit 2; }
done

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

restore() { gw 'pkill -x ddos_stage1 2>/dev/null; sleep 1; systemctl start ddos-stage1' >/dev/null 2>&1; }
stop_traffic() {
    atk "pkill -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
}
trap "stop_traffic; restore" EXIT

WORK=/root/empty_windows
gw "rm -rf $WORK; mkdir -p $WORK; systemctl stop ddos-stage1; sleep 1
    DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
    TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
    RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
        --egress-interface enp3s0 --egress-interface enp9s0 \$DEPLOY \$TUNING --capture-mode kernel \
        --baseline-path $WORK/baseline.json --baseline-ttl-secs 3600 > $WORK/sensor.log 2>&1 &
    sleep 6; date +%s > $WORK/start" \
    || { echo "could not start the sensor on the gateway" >&2; exit 2; }

echo "Legitimate traffic for $WARM_SECS seconds"
(atk "cd /root && SOURCE_IPS_FILE=/root/source.txt timeout $WARM_SECS locust -f locust.py --headless -u 150 -r 15 --run-time ${WARM_SECS}s >/dev/null 2>&1; true") &
(crowd "cd /root && SOURCE_IPS_FILE=/root/source_lab3.txt timeout $WARM_SECS locust -f locust.py --headless -u 150 -r 15 --run-time ${WARM_SECS}s >/dev/null 2>&1; true") &
wait
stop_traffic
gw "date +%s > $WORK/idle_start"
echo "Idle for $IDLE_SECS seconds"
sleep "$IDLE_SECS"
gw "date +%s > $WORK/idle_end; pkill -x ddos_stage1; sleep 2"

ANALYSIS=$(cat <<'EOF'
import json, re, sys, time, os
d = sys.argv[1]
max_drop, max_growth = float(sys.argv[2]), float(sys.argv[3])
os.environ["TZ"] = "UTC"; time.tzset()
idle0 = int(open(f"{d}/idle_start").read()); idle1 = int(open(f"{d}/idle_end").read())
ansi = re.compile(r"\x1b\[[0-9;]*m")
ts = re.compile(r"^\[?(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")
win = re.compile(r"Window #\d+\[victim=([0-9.]+)\]: r=.*?μ_h=([0-9.]+) σ_h=([0-9.]+) \(active=[0-9.]+\) \| cooldown=(\d+)")
warm = set(re.findall(r"Analysis \[victim=([0-9.]+)\]: warm-up complete", open(f"{d}/sensor.log", errors="replace").read()))
before, after = {}, {}
for line in open(f"{d}/sensor.log", errors="replace"):
    line = ansi.sub("", line)
    m = ts.match(line); w = win.search(line)
    if not m or not w:
        continue
    t = int(time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")))
    host, mu, sg, cd = w.group(1), float(w.group(2)), float(w.group(3)), int(w.group(4))
    if t < idle0:
        before[host] = (mu, sg, cd)
    elif t <= idle1:
        after[host] = (mu, sg, cd)
print(json.dumps({"warm": sorted(warm), "before": before, "after": after}))
EOF
)
LOCAL=$(mktemp -d)
for f in sensor.log idle_start idle_end; do
    scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST:$WORK/$f" "$LOCAL/$f" \
        || { echo "could not copy $f from the gateway" >&2; exit 2; }
done
JSON=$(python3 -I -c "$ANALYSIS" "$LOCAL" "$MAX_MEAN_DROP" "$MAX_SIGMA_GROWTH")
rm -rf "$LOCAL"
RESULT_JSON="$JSON" python3 -I - "$MAX_MEAN_DROP" "$MAX_SIGMA_GROWTH" "$MIN_MEAN" <<'PYEOF'
import json, sys
max_drop, max_growth, min_mean = float(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
import os
j = json.loads(os.environ["RESULT_JSON"])
hosts = [h for h in j["warm"] if h in j["before"] and h in j["after"]]
fails = 0
def check(name, ok):
    global fails
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        fails += 1
for h in hosts:
    b, a = j["before"][h], j["after"][h]
    print(f"INFO  {h}: mean {b[0]:.4f} to {a[0]:.4f}, sigma {b[1]:.4f} to {a[1]:.4f}, cooldown {b[2]} to {a[2]}")
check("at least one protected host finished its warm-up", len(hosts) > 0)
check(f"the entropy baseline mean fell by at most {max_drop} during the idle period",
      all(j["before"][h][0] - j["after"][h][0] <= max_drop for h in hosts) and len(hosts) > 0)
check("every cooldown is 0 at the end of the idle period", all(j["after"][h][2] == 0 for h in hosts) and len(hosts) > 0)
check(f"the entropy spread grew by at most {max_growth} during the idle period",
      all(j["after"][h][1] - j["before"][h][1] <= max_growth for h in hosts) and len(hosts) > 0)
check(f"the entropy baseline mean after the idle period is at least {min_mean}",
      all(j["after"][h][0] >= min_mean for h in hosts) and len(hosts) > 0)
print(f"END  {5 - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
PYEOF
