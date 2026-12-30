#!/usr/bin/env bash
# =============================================================================
# validate_v15_isolation.sh: check that merged detection still catches an
# attack on one ingress interface while legitimate traffic fills the other (V15).
# =============================================================================
#
# The sensor merges every ingress interface into one window per protected host.
# This test checks that a large volume of legitimate traffic on one interface
# does not hide an attack on the other, in both directions. The attacker VM sits
# behind enp2s0 and the crowd VM behind enp8s0. Five phases per backend, each
# started on a saved baseline:
#   C   legitimate traffic on both interfaces, no attack (false positives),
#   A1  the attack alone on enp2s0 (reference),
#   A2  the attack alone on enp8s0 (reference),
#   I1  the attack on enp2s0 while the crowd generates traffic on enp8s0,
#   I2  the attack on enp8s0 while the attacker VM generates traffic on enp2s0.
#
# Checks, each PASS or FAIL:
#   1. Phase C raises flags on at most FP_MAX_PERCENT percent of its windows.
#   2 and 3. Phases A1 and A2 flag at least RECALL_MIN_PERCENT percent of the
#      attack seconds (the reference).
#   4 and 5. Phases I1 and I2 flag at least RECALL_FRACTION percent of what the
#      matching reference flagged.
#   6 and 7. Phases I1 and I2 give the first flag within FIRST_FLAG_SLACK seconds
#      of the matching reference.
#   8. The lead-in before the attack, in I1 and I2, stays within the false
#      positive cap.
#   9. In I1 and I2 the sensor reports the attacked interface above its own normal
#      (per interface attribution) and not the interface carrying legitimate traffic.
#      Stage 2 logs Blocked or Rate Limited verdicts during I1 and I2.
#   10. Legitimate clients reach the victim in at least AVAILABILITY_MIN_PERCENT
#      percent of probes during the attack in I1 and I2.
# All thresholds are starting points, not proven values.
#
# The service is started again when the script ends.
#
# Usage: bash scripts/validate_v15_isolation.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, CROWD_HOST, CROWD_SSH_KEY, BACKENDS, LEGIT_MIX (steady, bursty,
#   sparse or nat, the shape of the legitimate traffic), WARMUP_SECS, LEAD_SECS,
#   RAMP_SECS (start-up burst of the traffic generators, left out of the false
#   positive counts), ATTACK_SECS, FP_MAX_PERCENT, RECALL_MIN_PERCENT, RECALL_FRACTION,
#   FIRST_FLAG_SLACK, AVAILABILITY_MIN_PERCENT
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
CROWD_SSH_KEY="${CROWD_SSH_KEY:-$REPO/.lab-ssh/192.168.15.10}"
BACKENDS="${BACKENDS:-kernel}"
LEGIT_MIX="${LEGIT_MIX:-steady}"
while [ $# -gt 0 ]; do
    case "$1" in
        --legit-mix) LEGIT_MIX="${2:-}"; shift 2 ;;
        --backends) BACKENDS="${2:-}"; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done
[[ "$LEGIT_MIX" =~ ^(steady|bursty|sparse|nat)$ ]] || { echo "LEGIT_MIX takes steady, bursty, sparse or nat" >&2; exit 2; }
WARMUP_SECS="${WARMUP_SECS:-900}"
SETTLE_SECS="${SETTLE_SECS:-15}"
LEAD_SECS="${LEAD_SECS:-85}"
RAMP_SECS="${RAMP_SECS:-65}"
ATTACK_SECS="${ATTACK_SECS:-40}"
FP_MAX_PERCENT="${FP_MAX_PERCENT:-5}"
RECALL_MIN_PERCENT="${RECALL_MIN_PERCENT:-50}"
RECALL_FRACTION="${RECALL_FRACTION:-80}"
FIRST_FLAG_SLACK="${FIRST_FLAG_SLACK:-10}"
AVAILABILITY_MIN_PERCENT="${AVAILABILITY_MIN_PERCENT:-80}"
for v in WARMUP_SECS SETTLE_SECS LEAD_SECS RAMP_SECS ATTACK_SECS FP_MAX_PERCENT RECALL_MIN_PERCENT RECALL_FRACTION FIRST_FLAG_SLACK AVAILABILITY_MIN_PERCENT; do
    [[ "${!v}" =~ ^[0-9]{1,4}$ ]] || { echo "$v must be a whole number" >&2; exit 2; }
done
for b in $BACKENDS; do
    [[ "$b" == "kernel" || "$b" == "pcap" ]] || { echo "BACKENDS takes kernel and pcap" >&2; exit 2; }
done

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
    atk "pkill hping3 2>/dev/null; pkill -f '[a]ttack_mp' 2>/dev/null; pkill -f '[l]ocust' 2>/dev/null; pkill -f '[c]url_probe' 2>/dev/null; true" >/dev/null 2>&1
    crowd "pkill -f '[l]ocust' 2>/dev/null; pkill -f '[u]dp_flood' 2>/dev/null; pkill -f '[c]url_probe' 2>/dev/null; true" >/dev/null 2>&1
}
trap "stop_traffic; restore" EXIT

WORK=/root/v15_isolation
TOTAL=$((LEAD_SECS + ATTACK_SECS + 5))

gw "rm -rf $WORK; mkdir -p $WORK; systemctl stop ddos-stage1; sleep 1; cp /var/lib/ddos_stage1/baselines.json $WORK/baseline.json" \
    || { echo "could not prepare the gateway" >&2; exit 2; }
scp -q -i "$CROWD_SSH_KEY" "${SSH_OPTS[@]}" "$REPO/traffic-gen/crowd/udp_flood.py" "$CROWD_HOST:/root/udp_flood.py" \
    || { echo "could not copy the flood tool to the crowd VM" >&2; exit 2; }

# A client probe: one request every half second to the victim web port, one line per
# probe, "epoch ok|fail".
PROBE='while :; do if curl -s -m 2 -o /dev/null http://10.0.0.20:8080/; then s=ok; else s=fail; fi; echo "$(date +%s) $s"; sleep 0.5; done'

# The legitimate traffic shape, chosen with LEGIT_MIX: steady browsing, bursty
# polling, sparse (few users), or NAT heavy (many users behind three addresses).
case "$LEGIT_MIX" in
    steady) LEGIT_LOCUST="locust -f locust.py --headless -u 150 -r 15"; LEGIT_SOURCES_N=0 ;;
    bursty) LEGIT_LOCUST="locust -f locust_shapeB.py --headless -u 100 -r 10"; LEGIT_SOURCES_N=0 ;;
    sparse) LEGIT_LOCUST="locust -f locust.py --headless -u 20 -r 2"; LEGIT_SOURCES_N=0 ;;
    nat) LEGIT_LOCUST="locust -f locust.py --headless -u 150 -r 15"; LEGIT_SOURCES_N=3 ;;
esac
# legit_sources <pool file>: the file the generator draws its addresses from; the
# NAT mix keeps only the first few addresses of the pool.
legit_sources() {
    if [ "$LEGIT_SOURCES_N" -gt 0 ]; then echo "/root/iso_nat_sources.txt"; else echo "$1"; fi
}

legit_crowd() {
    crowd "cd /root && head -n $LEGIT_SOURCES_N /root/source_lab3.txt > /root/iso_nat_sources.txt
           SOURCE_IPS_FILE=$(legit_sources /root/source_lab3.txt) timeout $TOTAL $LEGIT_LOCUST --run-time ${TOTAL}s >/root/iso_crowd.log 2>&1 &
           timeout $TOTAL bash -c '$PROBE' > /root/iso_probe.txt 2>/dev/null &
           wait" >/dev/null 2>&1
}
legit_attacker() {
    atk "cd /root && head -n $LEGIT_SOURCES_N /root/source.txt > /root/iso_nat_sources.txt
         SOURCE_IPS_FILE=$(legit_sources /root/source.txt) timeout $TOTAL $LEGIT_LOCUST --run-time ${TOTAL}s >/root/iso_legit.log 2>&1 &
         timeout $TOTAL bash -c '$PROBE' > /root/iso_probe.txt 2>/dev/null &
         wait" >/dev/null 2>&1
}
flood_attacker() {
    sleep "$LEAD_SECS"
    atk "timeout $((ATTACK_SECS + 5)) /root/attack_mp /root/targets.txt /root/source.txt $ATTACK_SECS >/dev/null 2>&1; pkill hping3 2>/dev/null; true" >/dev/null 2>&1
}
flood_crowd() {
    sleep "$LEAD_SECS"
    crowd "timeout $((ATTACK_SECS + 5)) python3 /root/udp_flood.py /root/targets.txt /root/source_lab3.txt $ATTACK_SECS 3 >/dev/null 2>&1; true" >/dev/null 2>&1
}

# run BACKEND PHASE: start the sensor, run the phase's traffic, stop the sensor.
# $WORK/BACKEND_PHASE.log is the sensor log and BACKEND_PHASE.times holds the epoch
# seconds of the start of the attack, the end of the attack and the stage 2 log
# line count before the phase.
run() {
    local backend="$1" phase="$2" name="${1}_${2}"
    stop_traffic
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        cp $WORK/baseline.json $WORK/baseline_$name.json
        RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
            --egress-interface enp3s0 --egress-interface enp9s0 \$DEPLOY \$TUNING --capture-mode $backend \
            --baseline-path $WORK/baseline_$name.json --baseline-ttl-secs 2592000 \
            > $WORK/$name.log 2>&1 &
        sleep 6; date +%s > $WORK/$name.start"
    # The first windows after a sensor start can trip a rate cap on every active flow.
    # Enforcement is cleared once the sensor has settled, before the attack starts.
    ( sleep "$SETTLE_SECS"; flush_enforcement ) &
    case "$phase" in
        C)  legit_crowd & legit_attacker & wait ;;
        A1) flood_attacker ;;
        A2) flood_crowd ;;
        I1) legit_crowd & flood_attacker & wait ;;
        I2) legit_attacker & flood_crowd & wait ;;
    esac
    wait
    gw "sleep 3; pkill -x ddos_stage1; sleep 2"
    # Client probe lines of the legitimate host, kept for the analysis.
    case "$phase" in
        I1) crowd "cat /root/iso_probe.txt" | gw "cat > $WORK/$name.probe" ;;
        I2) atk "cat /root/iso_probe.txt" | gw "cat > $WORK/$name.probe" ;;
        C)  crowd "cat /root/iso_probe.txt" | gw "cat > $WORK/$name.probe" ;;
    esac
}

flush_enforcement() {
    gw "/opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py flush" >/dev/null 2>&1
}

# Warm-up: the sensor learns a baseline from legitimate traffic on both interfaces, and
# every phase starts from a copy of it. A sensor still in warm-up makes no decisions.
# Each backend learns its own baseline, because the two measure the window rate differently.
warm_up() {
    local wb="$1"
    echo "Warming up the $wb baseline for $WARMUP_SECS seconds"
    stop_traffic
    flush_enforcement
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        rm -f $WORK/baseline_warm.json
        RUST_LOG=info nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --interface enp8s0 \
            --egress-interface enp3s0 --egress-interface enp9s0 \$DEPLOY \$TUNING --capture-mode $wb \
            --baseline-path $WORK/baseline_warm.json --baseline-ttl-secs 2592000 \
            > $WORK/warmup_$wb.log 2>&1 &"
    local saved=$TOTAL
    TOTAL=$WARMUP_SECS
    legit_crowd & legit_attacker & wait
    TOTAL=$saved
    gw "pkill -x ddos_stage1; sleep 3; cp $WORK/baseline_warm.json $WORK/baseline.json 2>/dev/null; ls -l $WORK/baseline.json" \
        || { echo "the warm-up produced no baseline" >&2; exit 2; }
    stop_traffic
}

for backend in $BACKENDS; do
    warm_up "$backend"
    for phase in C A1 A2 I1 I2; do
        flush_enforcement
        echo "Running $backend phase $phase"
        run "$backend" "$phase"
    done
done

ANALYSIS=$(cat <<'EOF'
import json, os, re, sys, time, sqlite3

d, lead, attack = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
backends = sys.argv[4].split()
ramp = int(sys.argv[5])
TS = re.compile(r"^\[?(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)")
os.environ["TZ"] = "UTC"
time.tzset()

def epoch(line):
    m = TS.match(line)
    if not m:
        return None
    return int(time.mktime(time.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")))

def phase_stats(name):
    start = int(open(f"{d}/{name}.start").read().strip())
    a0, a1 = start + lead, start + lead + attack
    flagged = set()
    windows = set()
    first = None
    unusual = set()
    for line in open(f"{d}/{name}.log", errors="replace"):
        t = epoch(line)
        if t is None:
            continue
        m = re.search(r"Interface (\S+) is carrying", line)
        if m and a0 <= t < a1 + 3:
            unusual.add(m.group(1))
        if "ANOMALY window" in line:
            if t >= start + ramp:
                flagged.add(t)
            if t >= a0 and first is None:
                first = t - a0
        elif "Window #" in line and t >= start + ramp:
            windows.add(t)
    during = [t for t in range(a0, a1)]
    hit = sum(1 for t in during if t in flagged)
    lead_secs = [t for t in range(start + ramp, a0)]
    lead_hit = sum(1 for t in lead_secs if t in flagged)
    total_hit = len(flagged)
    total_secs = max(len(windows), 1)
    probe = {"ok": 0, "fail": 0}
    pp = f"{d}/{name}.probe"
    if os.path.exists(pp):
        for line in open(pp, errors="replace"):
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and a0 <= int(parts[0]) < a1 and parts[1] in probe:
                probe[parts[1]] += 1
    n = probe["ok"] + probe["fail"]
    return {
        "attack_flag_pct": 100.0 * hit / max(len(during), 1),
        "lead_flag_pct": 100.0 * lead_hit / max(len(lead_secs), 1),
        "all_flag_pct": 100.0 * total_hit / total_secs,
        "first_flag_secs": first,
        "availability_pct": (100.0 * probe["ok"] / n) if n else None,
        "unusual_interfaces": sorted(unusual),
        "window": [a0, a1],
    }

def verdicts(a0, a1):
    try:
        c = sqlite3.connect("file:/var/lib/flod/stage2.db?mode=ro", uri=True, timeout=10)
        row = c.execute(
            "select count(*) from logs where timestamp >= ? and timestamp < ? and classification in (?, ?)",
            (a0, a1, "Blocked", "Rate Limited")).fetchone()
        return row[0]
    except Exception:
        return None

out = {}
for b in backends:
    for p in ("C", "A1", "A2", "I1", "I2"):
        s = phase_stats(f"{b}_{p}")
        if p in ("I1", "I2"):
            s["ddos_verdicts"] = verdicts(*s["window"])
        out[f"{b}_{p}"] = s
print(json.dumps(out))
EOF
)

JSON=$(gw "python3 - $WORK $LEAD_SECS $ATTACK_SECS '$BACKENDS' $RAMP_SECS <<'PYEOF'
$ANALYSIS
PYEOF")
echo "$JSON" > /tmp/v15_isolation_result.json

for backend in $BACKENDS; do
    verdict=$(JSON="$JSON" python3 - "$backend" "$FP_MAX_PERCENT" "$RECALL_MIN_PERCENT" "$RECALL_FRACTION" "$FIRST_FLAG_SLACK" "$AVAILABILITY_MIN_PERCENT" <<'PYEOF'
import json, os, sys
b, fp_max, rmin, rfrac, slack, avail = sys.argv[1], *[float(x) for x in sys.argv[2:]]
r = json.loads(os.environ["JSON"])
g = lambda p: r[f"{b}_{p}"]
def show(p):
    s = g(p)
    print(f"INFO  {b} {p}: attack seconds flagged {s['attack_flag_pct']:.0f}%, lead-in flagged {s['lead_flag_pct']:.0f}%, "
          f"first flag {s['first_flag_secs']}s, availability {s['availability_pct'] if s['availability_pct'] is None else round(s['availability_pct'])}%"
          + (f", enforcement verdicts {s['ddos_verdicts']}" if 'ddos_verdicts' in s else ""))
for p in ("C", "A1", "A2", "I1", "I2"):
    show(p)
checks = []
checks.append((f"{b}: legitimate traffic on both interfaces stays under {fp_max:.0f}% flagged", g("C")["all_flag_pct"] <= fp_max))
for p in ("A1", "A2"):
    checks.append((f"{b}: the attack alone ({p}) is flagged in at least {rmin:.0f}% of its seconds", g(p)["attack_flag_pct"] >= rmin))
for ref, mix in (("A1", "I1"), ("A2", "I2")):
    checks.append((f"{b}: {mix} keeps at least {rfrac:.0f}% of the {ref} recall",
                   g(mix)["attack_flag_pct"] >= rfrac / 100.0 * g(ref)["attack_flag_pct"]))
for ref, mix in (("A1", "I1"), ("A2", "I2")):
    a, m = g(ref)["first_flag_secs"], g(mix)["first_flag_secs"]
    checks.append((f"{b}: {mix} first flag within {slack:.0f}s of {ref}", m is not None and (a is None or m <= a + slack)))
checks.append((f"{b}: the lead-in before the attack stays under {fp_max:.0f}% flagged in I1 and I2",
               max(g("I1")["lead_flag_pct"], g("I2")["lead_flag_pct"]) <= fp_max))
for mix, hit, quiet in (("I1", "enp2s0", "enp8s0"), ("I2", "enp8s0", "enp2s0")):
    names = g(mix)["unusual_interfaces"]
    checks.append((f"{b}: {mix} reports {hit} above its own normal and not {quiet}", hit in names and quiet not in names))
checks.append((f"{b}: Stage 2 logs Blocked or Rate Limited verdicts during I1 and I2",
               all((g(p).get("ddos_verdicts") or 0) > 0 for p in ("I1", "I2"))))
checks.append((f"{b}: legitimate clients reach the victim in at least {avail:.0f}% of probes during I1 and I2",
               all(g(p)["availability_pct"] is not None and g(p)["availability_pct"] >= avail for p in ("I1", "I2"))))
for text, ok in checks:
    print(("PASS  " if ok else "FAIL  ") + text)
PYEOF
)
    echo "$verdict" | while IFS= read -r line; do
        case "$line" in
            PASS*) echo "$line"; ;;
            FAIL*) echo "$line"; ;;
            *) echo "$line" ;;
        esac
    done
    PASS=$((PASS + $(echo "$verdict" | grep -c '^PASS')))
    FAIL=$((FAIL + $(echo "$verdict" | grep -c '^FAIL')))
done

echo "END  $PASS passed, $FAIL failed"
[ "$FAIL" = "0" ]
