#!/usr/bin/env bash
# =============================================================================
# validate_flash_crowd_service.sh: check that FLOD's enforcement during a
# legitimate Flash Crowd does not harm the clients it is meant to protect.
# =============================================================================
#
# For each crowd type, two runs on the chosen capture backend with the same
# traffic: a control run with Stage 2 stopped (nothing is enforced) and a
# protected run with Stage 2 enforcing. Two client probes send a fixed rate of
# requests to the protected hosts, one from addresses of the Normal pool and one
# from addresses of the crowd pool. Each run has a phase before the crowd, the
# crowd, and a phase after it.
#
# Acceptance criteria, fixed before the first run (starting points, not proven
# values). For each pool, during the crowd, protected against control:
#   success rate at least MIN_SUCCESS, and at most MAX_SUCCESS_DROP below control
#   p95 latency at most MAX_P95_FACTOR times control plus P95_SLACK_MS
#   successful requests per second at least MIN_THROUGHPUT_RATIO of control
# and for the protected run overall:
#   no probe address is hard blocked at the end of the crowd
#   the success rate after the crowd is at least MIN_RECOVERY times the rate before it
# A control run whose own success rate is under MIN_SUCCESS fails the test, since
# it cannot show the cost of enforcement. Rate limited addresses are reported.
#
# Usage: bash scripts/validate_flash_crowd_service.sh [--capture-mode kernel|pcap]
#   [--crowds "ttl nat_dense"]
# Environment (optional): CAPTURE_MODE, CROWDS (ttl, nat_dense, even), WARM_SECS,
#   BEFORE_SECS, DURING_SECS, AFTER_SECS, PROBE_RATE, MIN_SUCCESS,
#   MAX_SUCCESS_DROP, MAX_P95_FACTOR, P95_SLACK_MS, MIN_THROUGHPUT_RATIO,
#   MIN_RECOVERY, GATEWAY_HOST, GATEWAY_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
CAPTURE_MODE="${CAPTURE_MODE:-kernel}"
CROWDS="${CROWDS:-ttl nat_dense}"
WARM_SECS="${WARM_SECS:-300}"
BEFORE_SECS="${BEFORE_SECS:-120}"
DURING_SECS="${DURING_SECS:-240}"
AFTER_SECS="${AFTER_SECS:-180}"
PROBE_RATE="${PROBE_RATE:-5}"
MIN_SUCCESS="${MIN_SUCCESS:-0.90}"
MAX_SUCCESS_DROP="${MAX_SUCCESS_DROP:-0.02}"
MAX_P95_FACTOR="${MAX_P95_FACTOR:-1.5}"
P95_SLACK_MS="${P95_SLACK_MS:-200}"
MIN_THROUGHPUT_RATIO="${MIN_THROUGHPUT_RATIO:-0.85}"
MIN_RECOVERY="${MIN_RECOVERY:-0.95}"
while [ $# -gt 0 ]; do
    case "$1" in
        --capture-mode) CAPTURE_MODE="${2:-}"; shift 2 ;;
        --crowds) CROWDS="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[[ "$CAPTURE_MODE" =~ ^(kernel|pcap)$ ]] || { echo "CAPTURE_MODE must be kernel or pcap" >&2; exit 2; }
for v in WARM_SECS BEFORE_SECS DURING_SECS AFTER_SECS PROBE_RATE P95_SLACK_MS; do
    [[ "${!v}" =~ ^[0-9]{1,5}$ ]] || { echo "$v must be a whole number" >&2; exit 2; }
done
for v in MIN_SUCCESS MAX_SUCCESS_DROP MAX_P95_FACTOR MIN_THROUGHPUT_RATIO MIN_RECOVERY; do
    [[ "${!v}" =~ ^[0-9]+(\.[0-9]+)?$ ]] || { echo "$v must be a number" >&2; exit 2; }
done
for c in $CROWDS; do
    [[ "$c" =~ ^(ttl|nat_dense|even)$ ]] || { echo "unknown crowd type: $c" >&2; exit 2; }
done

crowd_cmd() {
    case "$1" in
        ttl) echo "cd /root && TTL_MODE=randomized nohup python3 /root/high_traffic_ttl.py even /root/targets.txt /root/source_lab3.txt 3600 >/dev/null 2>&1 & true" ;;
        nat_dense) echo "cd /root && nohup /usr/local/bin/nat_crowd_dense /root/targets.txt /root/source_lab3.txt 3600 25 >/dev/null 2>&1 & true" ;;
        even) echo "cd /root && nohup /usr/local/bin/high_traffic even /root/targets.txt /root/source_lab3.txt 3600 >/dev/null 2>&1 & true" ;;
    esac
}

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
crowd() { ssh -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }
FWCLI="/opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py"

stop_traffic() {
    crowd "pkill -9 -f '[l]ocust' 2>/dev/null; pkill -9 -f '[h]igh_traffic_ttl' 2>/dev/null; pkill -9 -f '[n]at_crowd_dense' 2>/dev/null
           pkill -9 -f '[h]igh_traffic even' 2>/dev/null; pkill -9 -f '[p]robe_clients' 2>/dev/null; true" >/dev/null 2>&1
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

scp -q -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$REPO/scripts/probe_clients.py" "$CROWD_HOST:/root/probe_clients.py" \
    || { echo "could not copy the probe to the crowd host" >&2; exit 2; }
PRECHECK="$(crowd "python3 /root/probe_clients.py /root/targets.txt /root/source.txt 3 2 2>/dev/null" | awk -F, '$2 == 1 {n++} END {print n + 0}')"
if [ "${PRECHECK:-0}" -lt 1 ]; then
    echo "no target answered the probe before the test started; run scripts/prepare_benchmark_lab.sh first" >&2
    exit 2
fi
scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$REPO/scripts/replay_window_verdicts.py" "$GATEWAY_HOST:/root/replay_window_verdicts.py" \
    || { echo "could not copy the replay tool to the gateway" >&2; exit 2; }
WORK="$(mktemp -d)"
for pool in source.txt source_lab3.txt; do
    crowd "cat /root/$pool" > "$WORK/$pool" || { echo "could not read /root/$pool on the crowd host" >&2; exit 2; }
done

# run_one <crowd> <control|protected>
run_one() {
    local ctype="$1" variant="$2" d="/root/vfcs_$1_$2" out="$WORK/$1_$2"
    local probe_secs=$((BEFORE_SECS + DURING_SECS + AFTER_SECS + 5))
    mkdir -p "$out"
    echo "== $ctype crowd, $variant run on the $CAPTURE_MODE backend"
    gw "pkill -x ddos_stage1 2>/dev/null; systemctl stop ddos-stage1; systemctl stop ddos-stage2; $FWCLI flush >/dev/null 2>&1
        rm -rf $d; mkdir -p $d" >/dev/null 2>&1
    if [ "$variant" = "protected" ]; then
        reset_enforcement
    fi
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
            --egress-interface enp3s0 --egress-interface enp9s0 \$DEPLOY \$TUNING --capture-mode $CAPTURE_MODE \
            --baseline-path $d/baseline.json --baseline-ttl-secs 3600 --train-csv $d/rows.csv --label 0 > $d/sensor.log 2>&1 &
        sleep 6" || { echo "could not start the sensor" >&2; exit 2; }
    crowd "cd /root && nohup locust -f locust_ttl.py --headless -u 100 -r 10 --run-time 7200s >/dev/null 2>&1 & true" >/dev/null 2>&1
    sleep "$WARM_SECS"
    crowd "cd /root && nohup python3 /root/probe_clients.py /root/targets.txt /root/source.txt $probe_secs $PROBE_RATE > /root/vfcs_normal.csv 2>/dev/null &
           nohup python3 /root/probe_clients.py /root/targets.txt /root/source_lab3.txt $probe_secs $PROBE_RATE > /root/vfcs_crowd.csv 2>/dev/null & true" >/dev/null 2>&1
    local p0 p1 p2 p3
    p0=$(gw 'date +%s')
    sleep "$BEFORE_SECS"
    p1=$(gw 'date +%s')
    crowd "$(crowd_cmd "$ctype")" >/dev/null 2>&1
    sleep $((DURING_SECS - 15))
    gw "$FWCLI members block > $d/block.txt 2>/dev/null; $FWCLI members ratelimit > $d/ratelimit.txt 2>/dev/null; true" >/dev/null 2>&1
    sleep 15
    p2=$(gw 'date +%s')
    crowd "pkill -9 -f '[h]igh_traffic_ttl' 2>/dev/null; pkill -9 -f '[n]at_crowd_dense' 2>/dev/null; pkill -9 -f '[h]igh_traffic even' 2>/dev/null; true" >/dev/null 2>&1
    sleep "$AFTER_SECS"
    p3=$(gw 'date +%s')
    gw "$FWCLI members ratelimit > $d/ratelimit_after.txt 2>/dev/null
        : > $d/verdicts.txt
        for ph in 'before $p0 $p1' 'during $p1 $p2' 'after $p2 $p3'; do
            set -- \$ph
            lines=\$(journalctl -u ddos-stage2 --since \"\$(date -d @\$2 '+%F %T')\" --until \"\$(date -d @\$3 '+%F %T')\" --no-pager -o cat 2>/dev/null | grep 'Class-2 window')
            echo \"\$1 \$(printf '%s' \"\$lines\" | grep -c 'Class-2') \$(printf '%s' \"\$lines\" | grep -c 'Verdict from the model') \$(printf '%s' \"\$lines\" | grep -c 'dominant source rate rule') \$(printf '%s' \"\$lines\" | grep -c 'entropy or dominance rule')\" >> $d/verdicts.txt
            /opt/flod/stage2/venv/bin/python /root/replay_window_verdicts.py $d/rows.csv \$2 \$3 > $d/replay_\$1.json 2>/dev/null
        done
        pkill -x ddos_stage1; sleep 2; true" >/dev/null 2>&1
    stop_traffic
    echo "$p0 $p1 $p2 $p3" > "$out/marks"
    for f in block.txt ratelimit.txt ratelimit_after.txt verdicts.txt replay_before.json replay_during.json replay_after.json; do
        scp -q -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST:$d/$f" "$out/$f" 2>/dev/null || : > "$out/$f"
    done
    for f in normal crowd; do
        scp -q -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST:/root/vfcs_$f.csv" "$out/$f.csv" || : > "$out/$f.csv"
    done
    reset_enforcement
}

for c in $CROWDS; do
    run_one "$c" control
    run_one "$c" protected
done

ANALYSIS=$(cat <<'EOF'
import csv, json, os, sys
work = sys.argv[1]
crowds = sys.argv[2].split()
min_success, max_drop, p95_factor, p95_slack, min_thr, min_rec = [float(x) for x in sys.argv[3:9]]
pools = {"normal": set(open(f"{work}/source.txt").read().split()),
         "crowd": set(open(f"{work}/source_lab3.txt").read().split())}
fails = 0
total = 0
def check(name, ok):
    global fails, total
    total += 1
    print(("PASS  " if ok else "FAIL  ") + name)
    if not ok:
        fails += 1
def pct(values, q):
    if not values:
        return None
    s = sorted(values)
    return s[min(len(s) - 1, int(q * len(s)))]
def load(path):
    rows = []
    for line in open(path, errors="replace"):
        p = line.strip().split(",")
        if len(p) == 3:
            try:
                rows.append((float(p[0]), int(p[1]), float(p[2])))
            except ValueError:
                pass
    return rows
def phase(rows, a, b):
    sel = [r for r in rows if a <= r[0] < b]
    n = len(sel)
    ok = [r for r in sel if r[1] == 1]
    return {"n": n, "success": (len(ok) / n) if n else 0.0, "ok_per_s": len(ok) / max(1.0, b - a),
            "p95": pct([r[2] for r in ok], 0.95)}
def read_ips(path):
    return set(open(path).read().split()) if os.path.exists(path) else set()
for c in crowds:
    res = {}
    for variant in ("control", "protected"):
        d = f"{work}/{c}_{variant}"
        p0, p1, p2, p3 = [float(x) for x in open(f"{d}/marks").read().split()]
        res[variant] = {"marks": (p0, p1, p2, p3), "dir": d}
        for pool in pools:
            rows = load(f"{d}/{pool}.csv")
            res[variant][pool] = {"before": phase(rows, p0, p1), "during": phase(rows, p1, p2), "after": phase(rows, p2, p3)}
    for pool in pools:
        cd, pd_ = res["control"][pool]["during"], res["protected"][pool]["during"]
        pb, pa = res["protected"][pool]["before"], res["protected"][pool]["after"]
        print(f"INFO  {c} {pool}: control during success {cd['success']:.3f} p95 {cd['p95']} ok/s {cd['ok_per_s']:.2f} | "
              f"protected during success {pd_['success']:.3f} p95 {pd_['p95']} ok/s {pd_['ok_per_s']:.2f} | "
              f"protected before {pb['success']:.3f} after {pa['success']:.3f}")
        check(f"{c} {pool}: the control run answered at least {min_success:.2f} of requests during the crowd", cd["n"] > 0 and cd["success"] >= min_success)
        check(f"{c} {pool}: protected success {pd_['success']:.3f} is at least {min_success:.2f} and within {max_drop} of control {cd['success']:.3f}",
              pd_["n"] > 0 and pd_["success"] >= min_success and pd_["success"] >= cd["success"] - max_drop)
        if cd["p95"] is not None and pd_["p95"] is not None:
            check(f"{c} {pool}: protected p95 {pd_['p95']:.0f} ms is at most {p95_factor} x control {cd['p95']:.0f} ms + {p95_slack:.0f}",
                  pd_["p95"] <= p95_factor * cd["p95"] + p95_slack)
        else:
            check(f"{c} {pool}: both runs produced latency figures", False)
        check(f"{c} {pool}: protected throughput {pd_['ok_per_s']:.2f}/s is at least {min_thr} x control {cd['ok_per_s']:.2f}/s",
              pd_["ok_per_s"] >= min_thr * cd["ok_per_s"])
        check(f"{c} {pool}: success after the crowd {pa['success']:.3f} is at least {min_rec} x before {pb['success']:.3f}",
              pb["n"] > 0 and pa["success"] >= min_rec * pb["success"])
    vd = res["protected"]["dir"]
    verdict_rows = {}
    if os.path.exists(f"{vd}/verdicts.txt"):
        for line in open(f"{vd}/verdicts.txt"):
            p = line.split()
            if len(p) == 5:
                verdict_rows[p[0]] = [int(x) for x in p[1:]]
    for ph in ("before", "during", "after"):
        rp = f"{vd}/replay_{ph}.json"
        try:
            rj = json.loads(open(rp).read().strip().splitlines()[-1])
        except (OSError, ValueError, IndexError):
            rj = {}
        w = rj.get("windows", 0)
        share = (rj.get("ddos", 0) / w) if w else 0.0
        v = verdict_rows.get(ph, [0, 0, 0, 0])
        print(f"INFO  {c} {ph}: RandomForest replay {rj.get('ddos', 0)} DDoS of {w} windows ({share:.3f}), "
              f"Stage 2 logged {v[0]} DDoS verdicts (model {v[1]}, dominant source rule {v[2]}, entropy rule {v[3]})")
    blocked = read_ips(f"{res['protected']['dir']}/block.txt")
    limited = read_ips(f"{res['protected']['dir']}/ratelimit.txt")
    limited_after = read_ips(f"{res['protected']['dir']}/ratelimit_after.txt")
    for pool, addrs in pools.items():
        print(f"INFO  {c} {pool}: {len(blocked & addrs)} blocked, {len(limited & addrs)} rate limited at the end of the crowd, "
              f"{len(limited_after & addrs)} still rate limited after it (pool of {len(addrs)})")
        check(f"{c} {pool}: no probe address was hard blocked", len(blocked & addrs) == 0)
print(f"END  service preservation: {total - fails} passed, {fails} failed")
sys.exit(1 if fails else 0)
EOF
)
python3 -I -c "$ANALYSIS" "$WORK" "$CROWDS" "$MIN_SUCCESS" "$MAX_SUCCESS_DROP" "$MAX_P95_FACTOR" "$P95_SLACK_MS" "$MIN_THROUGHPUT_RATIO" "$MIN_RECOVERY"
STATUS=$?
rm -rf "$WORK"
echo "END  capture mode $CAPTURE_MODE, crowds: $CROWDS, status $STATUS"
exit "$STATUS"
