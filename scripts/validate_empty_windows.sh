#!/usr/bin/env bash
# =============================================================================
# validate_empty_windows.sh: check that empty and near empty windows do not
# steer the entropy baseline (2.8.2), on either capture backend.
# =============================================================================
#
# Before 2.8.2 an empty window (entropy 0.0) was fed into the entropy baseline and
# kept the cooldown armed. A window below --entropy-learn-min-packets is now
# ignored by the baseline. Each scenario starts its own sensor on the gateway and
# reads the sensor's debug log.
#
#   established  Traffic until warm-up is over, then idle. The entropy mean must
#                not fall, the spread must not grow, the cooldown must be 0.
#   cold         A trickle (windows under the threshold) first, then Normal
#                traffic. Warm-up must finish on the Normal traffic and the mean
#                must be at least MIN_MEAN.
#   trickle      Warm-up, then only a trickle (an attacker staying under the
#                threshold) followed by a concentrated flood. The trickle must not
#                move the baseline or raise a flag, and the flood must still be
#                flagged.
#   compare      A trickle, Normal traffic and flood sequence with the default
#                --entropy-learn-min-packets and with 1 (a window of one packet still
#                steers the baseline, as before 2.8.2). The flag rejects 0, so the
#                pre 2.8.2 treatment of completely empty windows cannot be rerun; this
#                comparison covers trickle windows only. The default must not raise the
#                false positive share or lower the flood share.
#
# The mean and spread checks cover the hosts the Normal traffic reaches (TARGET_IPS).
# A protected host that receives no traffic has no baseline to hold.
#
# Usage: bash scripts/validate_empty_windows.sh [--capture-mode kernel|pcap]
#   [--scenarios all|established|cold|trickle|compare]
# Environment (optional): CAPTURE_MODE (kernel or pcap, default kernel), SCENARIOS
#   (default "established cold trickle compare"), GATEWAY_HOST, GATEWAY_SSH_KEY,
#   ATTACK_HOST, ATTACK_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY, TARGET_IPS, WARM_SECS,
#   IDLE_SECS, COLD_TRICKLE_SECS, TRICKLE_SECS, FLOOD_SECS, AFTER_SECS,
#   MAX_MEAN_DROP, MAX_SIGMA_GROWTH, MIN_MEAN, MIN_FLOOD_SHARE, MAX_FP_SHARE
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
CAPTURE_MODE="${CAPTURE_MODE:-kernel}"
SCENARIOS="${SCENARIOS:-established cold trickle compare}"
TARGET_IPS="${TARGET_IPS:-10.0.0.2 10.0.0.3 10.0.0.4 10.0.0.5 10.0.0.6}"
WARM_SECS="${WARM_SECS:-600}"
IDLE_SECS="${IDLE_SECS:-420}"
COLD_TRICKLE_SECS="${COLD_TRICKLE_SECS:-150}"
TRICKLE_SECS="${TRICKLE_SECS:-240}"
FLOOD_SECS="${FLOOD_SECS:-90}"
AFTER_SECS="${AFTER_SECS:-120}"
MAX_MEAN_DROP="${MAX_MEAN_DROP:-0.05}"
MAX_SIGMA_GROWTH="${MAX_SIGMA_GROWTH:-0.05}"
MIN_MEAN="${MIN_MEAN:-0.80}"
MIN_FLOOD_SHARE="${MIN_FLOOD_SHARE:-0.50}"
MAX_FP_SHARE="${MAX_FP_SHARE:-0.05}"
while [ $# -gt 0 ]; do
    case "$1" in
        --capture-mode) CAPTURE_MODE="${2:-}"; shift 2 ;;
        --scenarios) SCENARIOS="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[ "$SCENARIOS" = "all" ] && SCENARIOS="established cold trickle compare"
[[ "$CAPTURE_MODE" =~ ^(kernel|pcap)$ ]] || { echo "CAPTURE_MODE must be kernel or pcap" >&2; exit 2; }
for v in WARM_SECS IDLE_SECS COLD_TRICKLE_SECS TRICKLE_SECS FLOOD_SECS AFTER_SECS; do
    [[ "${!v}" =~ ^[0-9]{1,5}$ ]] || { echo "$v must be a whole number" >&2; exit 2; }
done
for v in MAX_MEAN_DROP MAX_SIGMA_GROWTH MIN_MEAN MIN_FLOOD_SHARE MAX_FP_SHARE; do
    [[ "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "$v must be a number" >&2; exit 2; }
done
for ip in $TARGET_IPS; do
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "TARGET_IPS holds a bad address: $ip" >&2; exit 2; }
done
for s in $SCENARIOS; do
    [[ "$s" =~ ^(established|cold|trickle|compare)$ ]] || { echo "unknown scenario: $s" >&2; exit 2; }
done

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

normal_on() {
    atk "cd /root && SOURCE_IPS_FILE=/root/source.txt nohup locust -f locust.py --headless -u 150 -r 15 --run-time 7200s >/dev/null 2>&1 & true" >/dev/null 2>&1
    crowd "cd /root && SOURCE_IPS_FILE=/root/source_lab3.txt nohup locust -f locust.py --headless -u 150 -r 15 --run-time 7200s >/dev/null 2>&1 & true" >/dev/null 2>&1
}
normal_off() {
    atk "pkill -9 -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill -9 -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
}
trickle_on() {
    atk "for t in $TARGET_IPS; do nohup hping3 -S -p 80 -i u500000 \$t >/dev/null 2>&1 & done; true" >/dev/null 2>&1
}
trickle_off() { atk "pkill -9 -x hping3 2>/dev/null; true" >/dev/null 2>&1; }
flood_on() {
    atk "cd /root && nohup /usr/local/bin/concentrated_flood /root/targets.txt /root/source.txt 3600 1 >/dev/null 2>&1 & true" >/dev/null 2>&1
}
flood_off() {
    atk "pkill -9 -f '[c]oncentrated_flood' 2>/dev/null; pkill -9 -x hping3 2>/dev/null; true" >/dev/null 2>&1
}
stop_traffic() { normal_off; trickle_off; flood_off; }

# Empties both enforcement sets and restarts Stage 2, so a block from one scenario
# cannot hold back the next one's traffic.
reset_enforcement() {
    gw "H=/root/ddos-reduction-system-v8/scripts/benchmark_mode_switch.sh
        [ -f \$H ] && bash \$H reset-enforcement ddos-stage2.service ddos_blocklist ddos_ratelimit" >/dev/null 2>&1
}
restore() {
    gw 'pkill -x ddos_stage1 2>/dev/null; sleep 1; systemctl start ddos-stage1' >/dev/null 2>&1
    reset_enforcement
}
trap "stop_traffic; restore" EXIT

# start_sensor <dir> [extra sensor flags]
start_sensor() {
    local dir="$1" extra="${2:-}"
    gw "pkill -x ddos_stage1 2>/dev/null; systemctl stop ddos-stage1; sleep 1; rm -rf $dir; mkdir -p $dir
        DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
            --egress-interface enp3s0 --egress-interface enp9s0 \$DEPLOY \$TUNING --capture-mode $CAPTURE_MODE \
            --baseline-path $dir/baseline.json --baseline-ttl-secs 3600 $extra > $dir/sensor.log 2>&1 &
        sleep 6" || { echo "could not start the sensor on the gateway" >&2; exit 2; }
}
mark() { gw "echo '$2 '\$(date +%s) >> $1/marks"; }
stop_sensor() { gw "pkill -x ddos_stage1; sleep 2"; }
fetch() {
    local dir="$1" local_dir="$2"
    mkdir -p "$local_dir"
    for f in sensor.log marks; do
        scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST:$dir/$f" "$local_dir/$f" \
            || { echo "could not copy $f from the gateway" >&2; exit 2; }
    done
}

run_established() {
    local d=/root/vew_established
    echo "== established: traffic $WARM_SECS s, then idle $IDLE_SECS s"
    start_sensor $d; mark $d warm; normal_on; sleep "$WARM_SECS"
    normal_off; mark $d idle; sleep "$IDLE_SECS"; mark $d end; stop_sensor
    fetch $d "$WORK/established"
}
run_cold() {
    local d=/root/vew_cold
    echo "== cold: trickle $COLD_TRICKLE_SECS s, then Normal traffic $WARM_SECS s"
    start_sensor $d; mark $d trickle; trickle_on; sleep "$COLD_TRICKLE_SECS"
    trickle_off; mark $d normal; normal_on; sleep "$WARM_SECS"
    normal_off; mark $d end; stop_sensor
    fetch $d "$WORK/cold"
}
run_trickle() {
    local d=/root/vew_trickle
    echo "== trickle: warm-up $WARM_SECS s, trickle $TRICKLE_SECS s, flood $FLOOD_SECS s"
    start_sensor $d; mark $d warm; normal_on; sleep "$WARM_SECS"
    normal_off; mark $d trickle; trickle_on; sleep "$TRICKLE_SECS"
    trickle_off; mark $d flood; flood_on; sleep "$FLOOD_SECS"
    flood_off; mark $d end; stop_sensor
    reset_enforcement
    fetch $d "$WORK/trickle"
}
run_compare_variant() {
    local name="$1" extra="$2" d="/root/vew_compare_$1"
    echo "== compare ($name): warm-up $WARM_SECS s, trickle $IDLE_SECS s, Normal $AFTER_SECS s, flood $FLOOD_SECS s"
    start_sensor $d "$extra"; mark $d warm; normal_on; sleep "$WARM_SECS"
    normal_off; trickle_on; mark $d idle; sleep "$IDLE_SECS"
    trickle_off; mark $d after; normal_on; sleep "$AFTER_SECS"
    normal_off; mark $d flood; flood_on; sleep "$FLOOD_SECS"
    flood_off; mark $d end; stop_sensor
    reset_enforcement
    fetch $d "$WORK/compare_$name"
}

# Stage 2 stays stopped, so its rate limits cannot throttle the test traffic and
# change what the sensor sees. The exit trap restarts it.
gw 'systemctl stop ddos-stage2; /opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py flush' >/dev/null 2>&1

WORK="$(mktemp -d)"
for s in $SCENARIOS; do
    case "$s" in
        established) run_established ;;
        cold) run_cold ;;
        trickle) run_trickle ;;
        compare) run_compare_variant fixed ""; run_compare_variant old "--entropy-learn-min-packets 1" ;;
    esac
done

ANALYSIS=$(cat <<'EOF'
import json, re, sys, time, os
d = sys.argv[1]
os.environ["TZ"] = "UTC"; time.tzset()
marks = []
for line in open(f"{d}/marks"):
    parts = line.split()
    if len(parts) == 2:
        marks.append((parts[0], int(parts[1])))
ansi = re.compile(r"\x1b\[[0-9;]*m")
ts = re.compile(r"^\[?(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")
win = re.compile(r"Window #\d+\[victim=([0-9.]+)\]: r=.*?μ_h=([0-9.]+) σ_h=([0-9.]+) \(active=[0-9.]+\) \| cooldown=(\d+)")
anom = re.compile(r"ANOMALY window \d+ \[victim=([0-9.]+)\] \| flags=0x([0-9a-f]+)")
text = open(f"{d}/sensor.log", errors="replace").read()
warm = sorted(set(re.findall(r"Analysis \[victim=([0-9.]+)\]: warm-up complete", text)))
out = {"warm": warm, "phases": {}}
for i, (name, t0) in enumerate(marks[:-1]):
    out["phases"][name] = {"start": t0, "end": marks[i + 1][1], "hosts": {}}
for line in text.splitlines():
    line = ansi.sub("", line)
    m = ts.match(line)
    if not m:
        continue
    t = int(time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")))
    ph = None
    for name, p in out["phases"].items():
        if p["start"] <= t < p["end"]:
            ph = p; break
    if ph is None:
        continue
    w = win.search(line)
    if w:
        h = ph["hosts"].setdefault(w.group(1), {"windows": 0, "flags": 0})
        h["windows"] += 1
        h["mean"], h["sigma"], h["cooldown"] = float(w.group(2)), float(w.group(3)), int(w.group(4))
        h.setdefault("first_mean", h["mean"])
        h.setdefault("first_sigma", h["sigma"])
        continue
    a = anom.search(line)
    if a:
        h = ph["hosts"].setdefault(a.group(1), {"windows": 0, "flags": 0})
        h["flags"] += 1
        if int(a.group(2), 16) & 0x02:
            h["entropy_flags"] = h.get("entropy_flags", 0) + 1
print(json.dumps(out))
EOF
)

CHECKS=$(cat <<'EOF'
import json, os, sys
sc = sys.argv[1]
max_drop, max_growth, min_mean = float(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4])
min_flood, max_fp = float(sys.argv[5]), float(sys.argv[6])
targets = set(sys.argv[7].split())
j = json.loads(os.environ["RESULT_JSON"])
ph = j["phases"]
fails = 0
total = 0
def check(name, ok):
    global fails, total
    total += 1
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        fails += 1
def host(phase, h, key, default=None):
    return ph.get(phase, {}).get("hosts", {}).get(h, {}).get(key, default)
def last(phase, h):
    return host(phase, h, "mean"), host(phase, h, "sigma"), host(phase, h, "cooldown")
def share(phase, hosts, key):
    w = sum(host(phase, h, "windows", 0) for h in hosts)
    f = sum(host(phase, h, key, 0) for h in hosts)
    return (f / w) if w else 0.0, w
warm = [h for h in j["warm"] if h in targets]
if sc == "established":
    hosts = [h for h in warm if last("warm", h)[0] is not None and last("idle", h)[0] is not None]
    for h in hosts:
        b, a = last("warm", h), last("idle", h)
        print(f"INFO  {h}: mean {b[0]:.4f} to {a[0]:.4f}, sigma {b[1]:.4f} to {a[1]:.4f}, cooldown {b[2]} to {a[2]}")
    check("a host finished its warm-up", len(hosts) > 0)
    check(f"the entropy mean fell by at most {max_drop} during the idle period",
          bool(hosts) and all(last("warm", h)[0] - last("idle", h)[0] <= max_drop for h in hosts))
    check("every cooldown is 0 at the end of the idle period", bool(hosts) and all(last("idle", h)[2] == 0 for h in hosts))
    check(f"the entropy spread grew by at most {max_growth}", bool(hosts) and all(last("idle", h)[1] - last("warm", h)[1] <= max_growth for h in hosts))
    check(f"the entropy mean after the idle period is at least {min_mean}", bool(hosts) and all(last("idle", h)[0] >= min_mean for h in hosts))
elif sc == "cold":
    hosts = [h for h in warm if last("normal", h)[0] is not None]
    for h in hosts:
        m = last("normal", h)
        print(f"INFO  {h}: mean {m[0]:.4f}, sigma {m[1]:.4f}, cooldown {m[2]}")
    check("a host finished its warm-up on the Normal traffic that followed the trickle", len(hosts) > 0)
    check(f"the entropy mean at the end is at least {min_mean}", bool(hosts) and all(last("normal", h)[0] >= min_mean for h in hosts))
    check("every cooldown is 0 at the end", bool(hosts) and all(last("normal", h)[2] == 0 for h in hosts))
elif sc == "trickle":
    hosts = [h for h in warm if last("warm", h)[0] is not None and last("trickle", h)[0] is not None]
    for h in hosts:
        b, a = last("warm", h), last("trickle", h)
        print(f"INFO  {h}: mean {b[0]:.4f} to {a[0]:.4f}, sigma {b[1]:.4f} to {a[1]:.4f}")
    check("a host finished its warm-up", len(hosts) > 0)
    check(f"the trickle moved the entropy mean by at most {max_drop}", bool(hosts) and all(abs(last("warm", h)[0] - last("trickle", h)[0]) <= max_drop for h in hosts))
    check(f"the trickle grew the entropy spread by at most {max_growth}", bool(hosts) and all(last("trickle", h)[1] - last("warm", h)[1] <= max_growth for h in hosts))
    fp, n = share("trickle", hosts, "flags")
    print(f"INFO  flag share during the trickle {fp:.3f} over {n} windows")
    check(f"the trickle raised flags in at most {max_fp:.2f} of its windows", fp <= max_fp)
    fs, n = share("flood", hosts, "flags")
    best = max([host("flood", h, "flags", 0) / host("flood", h, "windows", 1) for h in hosts] or [0])
    print(f"INFO  flag share during the flood {fs:.3f} over {n} windows, best host {best:.3f}")
    check(f"the flood after the trickle was flagged in at least {min_flood:.2f} of the windows of its busiest host", best >= min_flood)
print(f"END  {sc}: {total - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
EOF
)

COMPARE=$(cat <<'EOF'
import json, os, sys
min_flood, max_fp = float(sys.argv[1]), float(sys.argv[2])
targets = set(sys.argv[3].split())
res = {}
for name in ("fixed", "old"):
    j = json.loads(os.environ["RESULT_" + name.upper()])
    ph = j["phases"]
    hosts = [h for h in j["warm"] if h in targets and h in ph.get("after", {}).get("hosts", {})]
    w = sum(ph["after"]["hosts"][h]["windows"] for h in hosts)
    f = sum(ph["after"]["hosts"][h].get("entropy_flags", 0) for h in hosts)
    best = max([ph["flood"]["hosts"].get(h, {}).get("flags", 0) / max(1, ph["flood"]["hosts"].get(h, {}).get("windows", 1)) for h in hosts] or [0])
    mean = [ph["after"]["hosts"][h]["first_mean"] for h in hosts]
    res[name] = {"fp": (f / w) if w else 0.0, "windows": w, "flood": best, "mean_after_idle": (sum(mean) / len(mean)) if mean else 0.0, "hosts": len(hosts)}
for name in ("fixed", "old"):
    r = res[name]
    print(f"INFO  {name}: {r['hosts']} hosts, entropy mean after idle {r['mean_after_idle']:.4f}, entropy flag share on Normal after idle {r['fp']:.3f} ({r['windows']} windows), flood share on the busiest host {r['flood']:.3f}")
fails = 0
def check(name, ok):
    global fails
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        fails += 1
check("hosts finished warm-up in both runs", res["fixed"]["hosts"] > 0 and res["old"]["hosts"] > 0)
check(f"with the fix, Normal traffic after idle raises an entropy flag in at most {max_fp:.2f} of windows", res["fixed"]["fp"] <= max_fp)
check("the fix does not raise the entropy flag share on Normal traffic after idle", res["fixed"]["fp"] <= res["old"]["fp"] + 0.02)
check(f"with the fix, the flood is flagged in at least {min_flood:.2f} of the windows of its busiest host", res["fixed"]["flood"] >= min_flood)
check("the fix does not lower the flood flag share", res["fixed"]["flood"] >= res["old"]["flood"] - 0.05)
print(f"END  compare: {5 - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
EOF
)

STATUS=0
for s in $SCENARIOS; do
    case "$s" in
        compare)
            RESULT_FIXED=$(python3 -I -c "$ANALYSIS" "$WORK/compare_fixed") || exit 2
            RESULT_OLD=$(python3 -I -c "$ANALYSIS" "$WORK/compare_old") || exit 2
            export RESULT_FIXED RESULT_OLD
            python3 -I -c "$COMPARE" "$MIN_FLOOD_SHARE" "$MAX_FP_SHARE" "$TARGET_IPS" || STATUS=1
            ;;
        *)
            RESULT_JSON=$(python3 -I -c "$ANALYSIS" "$WORK/$s") || exit 2
            export RESULT_JSON
            python3 -I -c "$CHECKS" "$s" "$MAX_MEAN_DROP" "$MAX_SIGMA_GROWTH" "$MIN_MEAN" "$MIN_FLOOD_SHARE" "$MAX_FP_SHARE" "$TARGET_IPS" || STATUS=1
            ;;
    esac
done
rm -rf "$WORK"
echo "END  capture mode $CAPTURE_MODE, scenarios: $SCENARIOS"
exit "$STATUS"
