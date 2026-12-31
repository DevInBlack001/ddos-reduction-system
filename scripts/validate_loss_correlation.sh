#!/usr/bin/env bash
# =============================================================================
# validate_loss_correlation.sh: correlate capture loss with the sensor's rate
# correction, its quarantine decisions and the detection outcome (V12).
# =============================================================================
#
# The libpcap backend runs the same flood with a shrinking capture buffer, so the
# loss rises from none to heavy while everything else stays equal. A sampler on
# the gateway reads the ingress NIC's own packet counter every second, which
# counts every packet whether or not the sensor kept it. Per buffer size the
# script reports, from the sensor's window lines and the NIC samples:
#   the loss the sensor measured, and the share of windows over the quarantine ratio
#   the corrected window rate against the NIC's packets per second
#   entropy flags raised on quarantined windows
#   the share of windows flagged on rate, and the share the deployed RandomForest
#   calls DDoS (the windows are replayed through it)
#
# Checks, thresholds are starting points, not proven values:
#   1. The measured loss at the smallest buffer is above the loss at the default.
#   2. Quarantined windows raise no entropy flag.
#   3. For windows with loss under MAX_CORRECTABLE_LOSS, the median corrected rate
#      is within RATE_TOLERANCE of the NIC rate.
#   4. At every buffer size at least MIN_FLAG_SHARE of the flood windows are
#      flagged on rate.
#   5. At every buffer size at least MIN_DDOS_SHARE of the flood windows are
#      called DDoS by the RandomForest.
#
# Stage 2 stays stopped during the runs and starts again when the script ends.
#
# Usage: bash scripts/validate_loss_correlation.sh
# Environment (optional): BUFFERS_KIB (default "64 256 1024 131072"), FLOOD_SECS
#   (default 60), MAX_CORRECTABLE_LOSS (0.5), RATE_TOLERANCE (0.30),
#   MIN_FLAG_SHARE (0.5), MIN_DDOS_SHARE (0.5), MIN_SMALL_BUFFER_LOSS (0.005),
#   SENSOR_CPU (default 0, the gateway CPU the sensor is pinned to), SENSOR_NICE
#   (default 10), STALL_MS (default 900, 1 to 999: the sensor is paused this many
#   milliseconds every STALL_EVERY seconds, default 4, during the flood, so a small
#   capture buffer overflows and the kernel drops packets; 0 turns the pauses off),
#   HOGS (default 0, busy loops pinned to the sensor's CPU as extra load),
#   GATEWAY_HOST, GATEWAY_SSH_KEY,
#   ATTACK_HOST, ATTACK_SSH_KEY, INGRESS_IFACE (default enp2s0)
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
INGRESS_IFACE="${INGRESS_IFACE:-enp2s0}"
BUFFERS_KIB="${BUFFERS_KIB:-64 256 1024 131072}"
FLOOD_SECS="${FLOOD_SECS:-60}"
MAX_CORRECTABLE_LOSS="${MAX_CORRECTABLE_LOSS:-0.5}"
RATE_TOLERANCE="${RATE_TOLERANCE:-0.30}"
MIN_FLAG_SHARE="${MIN_FLAG_SHARE:-0.5}"
MIN_DDOS_SHARE="${MIN_DDOS_SHARE:-0.5}"
HOGS="${HOGS:-0}"
STALL_MS="${STALL_MS:-900}"
STALL_EVERY="${STALL_EVERY:-4}"
[[ "$STALL_MS" =~ ^[0-9]{1,3}$ && "$STALL_EVERY" =~ ^[0-9]{1,2}$ ]] || { echo "STALL_MS and STALL_EVERY must be whole numbers" >&2; exit 2; }
STALL_FRAC="$(printf '%03d' "$((10#$STALL_MS))")"
SENSOR_CPU="${SENSOR_CPU:-0}"
SENSOR_NICE="${SENSOR_NICE:-10}"
MIN_SMALL_BUFFER_LOSS="${MIN_SMALL_BUFFER_LOSS:-0.005}"
[[ "$HOGS" =~ ^[0-9]{1,2}$ ]] || { echo "HOGS must be a whole number" >&2; exit 2; }
[[ "$SENSOR_CPU" =~ ^[0-9]{1,3}$ ]] || { echo "SENSOR_CPU must be a CPU number" >&2; exit 2; }
[[ "$SENSOR_NICE" =~ ^[0-9]{1,2}$ ]] || { echo "SENSOR_NICE must be a whole number from 0 to 19" >&2; exit 2; }
[[ "$MIN_SMALL_BUFFER_LOSS" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "MIN_SMALL_BUFFER_LOSS must be a number" >&2; exit 2; }
[[ "$INGRESS_IFACE" =~ ^[A-Za-z0-9_.-]{1,15}$ ]] || { echo "INGRESS_IFACE is not an interface name" >&2; exit 2; }
for b in $BUFFERS_KIB; do
    [[ "$b" =~ ^[0-9]{1,7}$ ]] || { echo "BUFFERS_KIB holds a bad value: $b" >&2; exit 2; }
done
[[ "$FLOOD_SECS" =~ ^[0-9]{1,5}$ ]] || { echo "FLOOD_SECS must be a whole number" >&2; exit 2; }
for v in MAX_CORRECTABLE_LOSS RATE_TOLERANCE MIN_FLAG_SHARE MIN_DDOS_SHARE; do
    [[ "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "$v must be a number" >&2; exit 2; }
done

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }
FWCLI="/opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py"

stop_flood() {
    atk "pkill -9 -f '[a]ttack_mp' 2>/dev/null; pkill -9 -x hping3 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill -9 -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
    gw "pkill -9 -x yes 2>/dev/null; true" >/dev/null 2>&1
}
restore() {
    gw 'pkill -x ddos_stage1 2>/dev/null; pkill -f "[n]ic_sampler" 2>/dev/null; sleep 1; systemctl start ddos-stage1; systemctl start ddos-stage2' >/dev/null 2>&1
    gw "$FWCLI flush" >/dev/null 2>&1
}
trap "stop_flood; restore" EXIT

D=/root/vlc
scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$REPO/scripts/replay_window_verdicts.py" "$GATEWAY_HOST:/root/replay_window_verdicts.py" \
    || { echo "could not copy the replay script to the gateway" >&2; exit 2; }
gw "systemctl stop ddos-stage2; $FWCLI flush >/dev/null 2>&1; systemctl stop ddos-stage1; rm -rf $D; mkdir -p $D" >/dev/null 2>&1 \
    || { echo "could not prepare the gateway" >&2; exit 2; }

WORK="$(mktemp -d)"
for kib in $BUFFERS_KIB; do
    echo "== libpcap buffer $kib KiB, flood $FLOOD_SECS s"
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        RUST_LOG=debug nohup taskset -c $SENSOR_CPU nice -n $SENSOR_NICE /usr/local/bin/ddos_stage1 --interface $INGRESS_IFACE --egress-interface enp3s0 \
            \$DEPLOY \$TUNING --capture-mode pcap --pcap-buffer-kib $kib --baseline-path $D/baseline_$kib.json \
            --baseline-ttl-secs 3600 --train-csv $D/rows_$kib.csv --label 2 > $D/sensor_$kib.log 2>&1 &
        sleep 8" || { echo "could not start the sensor" >&2; exit 2; }
    crowd "cd /root && nohup locust -f locust_ttl.py --headless -u 100 -r 10 --run-time 7200s >/dev/null 2>&1 & true" >/dev/null 2>&1
    gw "for i in \$(seq 1 90); do grep -q 'warm-up complete' $D/sensor_$kib.log 2>/dev/null && break; sleep 5; done; sleep 20" >/dev/null 2>&1
    crowd "pkill -9 -f '[l]ocust' 2>/dev/null; true" >/dev/null 2>&1
    gw "nohup bash -c 'while true; do echo \$(date +%s) \$(cat /sys/class/net/$INGRESS_IFACE/statistics/rx_packets); sleep 1; done' > $D/nic_$kib.txt 2>&1 &
        echo \$! > $D/nic_$kib.pid; date +%s > $D/t0_$kib" >/dev/null 2>&1
    gw "for i in \$(seq 1 $HOGS); do nohup taskset -c $SENSOR_CPU yes > /dev/null 2>&1 & done
        if [ $STALL_MS -gt 0 ]; then
            nohup bash -c 'while true; do sleep $STALL_EVERY; pkill -STOP -x ddos_stage1; sleep 0.$STALL_FRAC; pkill -CONT -x ddos_stage1; done' > /dev/null 2>&1 &
            echo \$! > $D/stall_$kib.pid
        fi; true" >/dev/null 2>&1
    atk "cd /root && timeout $((FLOOD_SECS + 5)) /root/attack_mp /root/targets.txt /root/source.txt $FLOOD_SECS >/dev/null 2>&1; pkill -9 -x hping3 2>/dev/null; true" >/dev/null 2>&1
    gw "kill \$(cat $D/stall_$kib.pid 2>/dev/null) 2>/dev/null; pkill -CONT -x ddos_stage1 2>/dev/null
        pkill -9 -x yes 2>/dev/null; date +%s > $D/t1_$kib; kill \$(cat $D/nic_$kib.pid) 2>/dev/null; pkill -x ddos_stage1; sleep 2" >/dev/null 2>&1
    RES=$(gw "/opt/flod/stage2/venv/bin/python /root/replay_window_verdicts.py $D/rows_$kib.csv \$(cat $D/t0_$kib) \$(cat $D/t1_$kib)" 2>&1 | tail -1)
    echo "$RES" > "$WORK/replay_$kib.json"
    for f in sensor_$kib.log nic_$kib.txt t0_$kib t1_$kib; do
        scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST:$D/$f" "$WORK/$f" || { echo "could not copy $f" >&2; exit 2; }
    done
    stop_flood
done

ANALYSIS=$(cat <<'EOF'
import json, os, re, statistics, sys, time
work = sys.argv[1]
buffers = sys.argv[2].split()
max_loss, tol, min_flag, min_ddos, min_small = [float(x) for x in sys.argv[3:8]]
quarantine = 0.10
os.environ["TZ"] = "UTC"; time.tzset()
ts = re.compile(r"^\[?(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")
ansi = re.compile(r"\x1b\[[0-9;]*m")
win = re.compile(r"Window #(\d+)\[victim=([^\]]+)\]: r=([0-9.]+) pps \| h=([0-9.]+) bits \| loss=([0-9.]+)")
anom = re.compile(r"ANOMALY window (\d+) \[victim=([^\]]+)\] \| flags=0x([0-9a-f]+)")
fails = 0
total = 0
def check(name, ok):
    global fails, total
    total += 1
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        fails += 1
median_loss = {}
for kib in buffers:
    t0 = int(open(f"{work}/t0_{kib}").read()); t1 = int(open(f"{work}/t1_{kib}").read())
    nic = {}
    for line in open(f"{work}/nic_{kib}.txt"):
        p = line.split()
        if len(p) == 2 and p[0].isdigit() and p[1].isdigit():
            nic[int(p[0])] = int(p[1])
    wins, flags = {}, {}
    for line in open(f"{work}/sensor_{kib}.log", errors="replace"):
        line = ansi.sub("", line)
        m = ts.match(line)
        if not m:
            continue
        t = int(time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")))
        if not (t0 <= t < t1):
            continue
        w = win.search(line)
        if w:
            wins[(int(w.group(1)), w.group(2))] = (t, float(w.group(3)), float(w.group(5)))
            continue
        a = anom.search(line)
        if a:
            flags[(int(a.group(1)), a.group(2))] = int(a.group(3), 16)
    n = len(wins)
    losses = sorted(v[2] for v in wins.values())
    quarantined = [k for k, v in wins.items() if v[2] > quarantine]
    med_loss = statistics.mean(losses) if losses else 0.0
    median_loss[kib] = med_loss
    entropy_flags = sum(1 for k in quarantined if flags.get(k, 0) & 0x02)
    rate_flagged = sum(1 for k in wins if flags.get(k, 0) & 0x01)
    # corrected rate against the NIC: total across targets per second versus the NIC pps
    per_victim = {}
    for (k, v) in wins.items():
        per_victim.setdefault((v[0], k[1]), []).append(v)
    per_sec = {}
    for (t, victim), items in per_victim.items():
        per_sec.setdefault(t, []).append((statistics.mean(i[1] for i in items), max(i[2] for i in items)))
    ratios = []
    for t, items in per_sec.items():
        if t in nic and (t - 1) in nic and nic[t] > nic[t - 1]:
            pps = nic[t] - nic[t - 1]
            if all(i[1] <= max_loss for i in items):
                ratios.append(sum(i[0] for i in items) / pps)
    ratio = statistics.median(ratios) if ratios else None
    rp = json.loads(open(f"{work}/replay_{kib}.json").read() or "{}")
    ddos_share = (rp.get("ddos", 0) / rp["windows"]) if rp.get("windows") else 0.0
    flag_share = (rate_flagged / n) if n else 0.0
    print(f"INFO  buffer {kib} KiB: {n} windows, mean window loss {med_loss:.4f}, {len(quarantined)} quarantined, "
          f"{entropy_flags} entropy flags on them, rate flagged {flag_share:.3f}, RF DDoS {ddos_share:.3f}, "
          f"corrected rate over NIC rate median {('%.2f' % ratio) if ratio is not None else 'n/a'} over {len(ratios)} seconds")
    check(f"buffer {kib} KiB: the flood produced windows", n > 0)
    check(f"buffer {kib} KiB: quarantined windows raised no entropy flag", entropy_flags == 0)
    if ratio is not None:
        check(f"buffer {kib} KiB: corrected rate is within {tol:.2f} of the NIC rate (ratio {ratio:.2f})", abs(ratio - 1.0) <= tol)
    check(f"buffer {kib} KiB: at least {min_flag:.2f} of windows flagged on rate ({flag_share:.3f})", flag_share >= min_flag)
    check(f"buffer {kib} KiB: at least {min_ddos:.2f} of windows called DDoS ({ddos_share:.3f})", ddos_share >= min_ddos)
if len(buffers) >= 2:
    small, big = buffers[0], buffers[-1]
    check(f"the {small} KiB buffer lost packets: mean window loss {median_loss[small]:.4f} is at least {min_small}", median_loss[small] >= min_small)
    check(f"the mean window loss at {small} KiB ({median_loss[small]:.4f}) exceeds the loss at {big} KiB ({median_loss[big]:.4f}) by at least {min_small}", median_loss[small] - median_loss[big] >= min_small)
print(f"END  loss correlation: {total - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
EOF
)
python3 -I -c "$ANALYSIS" "$WORK" "$BUFFERS_KIB" "$MAX_CORRECTABLE_LOSS" "$RATE_TOLERANCE" "$MIN_FLAG_SHARE" "$MIN_DDOS_SHARE" "$MIN_SMALL_BUFFER_LOSS"
STATUS=$?
rm -rf "$WORK"
exit "$STATUS"
