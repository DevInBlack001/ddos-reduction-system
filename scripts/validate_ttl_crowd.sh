#!/usr/bin/env bash
# =============================================================================
# validate_ttl_crowd.sh: check that a Flash Crowd whose clients each have their
# own TTL is not classified as a DDoS, on either capture backend.
# =============================================================================
#
# Each repeat starts a fresh test sensor on the gateway, runs Normal TTL diverse
# traffic until the baseline is established, adds a Flash Crowd whose sources
# each carry their own TTL (TTL_MODE=randomized, so the TTL variance is never
# zero), and replays every window of the crowd through the deployed RandomForest.
# It passes when the share of crowd windows classified DDoS stays at or under
# MAX_DDOS_SHARE (a starting point, not a proven value) in every repeat, and the
# crowd really raised the rate (median rate ratio at least MIN_RATE_RATIO).
#
# Usage: bash scripts/validate_ttl_crowd.sh [--capture-mode kernel|pcap]
# Environment (optional): CAPTURE_MODE, REPEATS (default 2), NORMAL_SECS (default
#   420), CROWD_SECS (default 240), MAX_DDOS_SHARE (default 0.02), MIN_RATE_RATIO
#   (default 1.5), GATEWAY_HOST, GATEWAY_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
CAPTURE_MODE="${CAPTURE_MODE:-kernel}"
REPEATS="${REPEATS:-2}"
NORMAL_SECS="${NORMAL_SECS:-420}"
CROWD_SECS="${CROWD_SECS:-240}"
MAX_DDOS_SHARE="${MAX_DDOS_SHARE:-0.02}"
MIN_RATE_RATIO="${MIN_RATE_RATIO:-1.5}"
while [ $# -gt 0 ]; do
    case "$1" in
        --capture-mode) CAPTURE_MODE="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[[ "$CAPTURE_MODE" =~ ^(kernel|pcap)$ ]] || { echo "CAPTURE_MODE must be kernel or pcap" >&2; exit 2; }
for v in REPEATS NORMAL_SECS CROWD_SECS; do
    [[ "${!v}" =~ ^[0-9]{1,5}$ ]] || { echo "$v must be a whole number" >&2; exit 2; }
done
for v in MAX_DDOS_SHARE MIN_RATE_RATIO; do
    [[ "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "$v must be a number" >&2; exit 2; }
done

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }

stop_traffic() {
    crowd "pkill -9 -f '[l]ocust' 2>/dev/null; pkill -9 -f '[h]igh_traffic_ttl' 2>/dev/null; true" >/dev/null 2>&1
}
reset_enforcement() {
    gw "H=/root/ddos-reduction-system-v8/scripts/benchmark_mode_switch.sh
        [ -f \$H ] && bash \$H reset-enforcement ddos-stage2.service ddos_blocklist ddos_ratelimit" >/dev/null 2>&1
}
restore() {
    gw 'pkill -x ddos_stage1 2>/dev/null; sleep 1; systemctl start ddos-stage1' >/dev/null 2>&1
    reset_enforcement
}
trap "stop_traffic; restore" EXIT

D=/root/vtc
scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$REPO/scripts/replay_window_verdicts.py" "$GATEWAY_HOST:/root/replay_window_verdicts.py" \
    || { echo "could not copy the replay script to the gateway" >&2; exit 2; }

# Stage 2 stays stopped during the repeats, so its own rate limits cannot throttle
# the test traffic and change the windows being judged. The exit trap restarts it.
gw 'systemctl stop ddos-stage2; /opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py flush' >/dev/null 2>&1

STATUS=0
for i in $(seq 1 "$REPEATS"); do
    echo "== repeat $i of $REPEATS on the $CAPTURE_MODE backend: Normal $NORMAL_SECS s, crowd $CROWD_SECS s"
    gw "pkill -x ddos_stage1 2>/dev/null; systemctl stop ddos-stage1; sleep 1; rm -rf $D; mkdir -p $D
        DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
            --egress-interface enp3s0 --egress-interface enp9s0 \$DEPLOY \$TUNING --capture-mode $CAPTURE_MODE \
            --baseline-path $D/baseline.json --baseline-ttl-secs 3600 --train-csv $D/rows.csv --label 1 > $D/sensor.log 2>&1 &
        sleep 6" || { echo "could not start the sensor" >&2; exit 2; }
    TS=$(gw 'date +%s')
    crowd "cd /root && nohup locust -f locust_ttl.py --headless -u 100 -r 10 --run-time 7200s >/dev/null 2>&1 & true" >/dev/null 2>&1
    sleep "$NORMAL_SECS"
    T0=$(gw 'date +%s')
    crowd "cd /root && TTL_MODE=randomized nohup python3 /root/high_traffic_ttl.py even /root/targets.txt /root/source_lab3.txt 3600 >/dev/null 2>&1 & true" >/dev/null 2>&1
    sleep "$CROWD_SECS"
    T1=$(gw 'date +%s')
    stop_traffic
    gw "pkill -x ddos_stage1; sleep 2"
    RES=$(gw "/opt/flod/stage2/venv/bin/python /root/replay_window_verdicts.py $D/rows.csv $T0 $T1" 2>&1 | tail -1)
    NRES=$(gw "/opt/flod/stage2/venv/bin/python /root/replay_window_verdicts.py $D/rows.csv $TS $T0" 2>&1 | tail -1)
    reset_enforcement
    echo "INFO  crowd phase: $RES"
    echo "INFO  Normal phase: $NRES"
    RES_JSON="$RES" NORMAL_JSON="$NRES" python3 -I -c '
import json, os, sys
max_share, min_ratio = float(sys.argv[1]), float(sys.argv[2])
try:
    r = json.loads(os.environ["RES_JSON"])
    nm = json.loads(os.environ["NORMAL_JSON"])
except ValueError:
    print("FAIL  the replay printed no result"); sys.exit(1)
nshare = (nm["ddos"] / nm["windows"]) if nm["windows"] else 1.0
print(("PASS  " if nm["windows"] > 0 and nshare <= max_share else "FAIL  ") + f"DDoS share of Normal windows {nshare:.3f} over {nm['"'"'windows'"'"']} windows (limit {max_share})")
n = r["windows"]
share = (r["ddos"] / n) if n else 1.0
ok_rate = r["rate_ratio_median"] is not None and r["rate_ratio_median"] >= min_ratio
ok_ttl = r["ttl_variance_median"] is not None and r["ttl_variance_median"] > 0
print(("PASS  " if n > 0 else "FAIL  ") + f"the crowd produced windows ({n})")
print(("PASS  " if ok_rate else "FAIL  ") + f"the crowd raised the rate (median ratio {r['"'"'rate_ratio_median'"'"']}, need {min_ratio})")
print(("PASS  " if ok_ttl else "FAIL  ") + f"the sources had varied TTLs (median TTL variance {r['"'"'ttl_variance_median'"'"']})")
print(("PASS  " if share <= max_share else "FAIL  ") + f"DDoS share of crowd windows {share:.3f} (limit {max_share})")
sys.exit(0 if nm["windows"] > 0 and nshare <= max_share and n > 0 and ok_rate and ok_ttl and share <= max_share else 1)
' "$MAX_DDOS_SHARE" "$MIN_RATE_RATIO" || STATUS=1
done
echo "END  capture mode $CAPTURE_MODE, $REPEATS repeats, status $STATUS"
exit "$STATUS"
