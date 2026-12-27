#!/usr/bin/env bash
# =============================================================================
# validate_v13_sketch.sh: check that source counting stays bounded and keeps
# its meaning when the exact source table is full (V13).
# =============================================================================
#
# The gateway's sensor service is stopped, and the sensor is started by hand
# for each run against a copy of its saved baseline. The attacker VM floods the
# protected network from its source addresses while the sensor logs each window.
#
# Runs:
#   1. Kernel backend, default map sizes: the exact table holds every source.
#   2. Kernel backend with --max-sources 8: most sources go to the sketch.
#   3. libpcap backend, default sizes.
#   4. libpcap backend with --max-sources 2 (its table is per protected host).
#   5. Kernel backend, --max-sources 4096, forged source per packet (hping3).
#
# Checks, each PASS or FAIL:
#   1. The sensor loads the object with the sketch maps (verifier accepts it).
#   2. With a full exact table the kernel status line never counts more
#      distinct sources than the table plus the heavy set (8 + 1,024).
#   3. A full exact table is not reported as loss (median window loss under 0.01).
#   4. The sketch run reads the same flood's entropy within 0.1 of the exact run
#      (kernel backend, medians over the flood).
#   5. The same holds on the libpcap backend.
#   6. The sketch is used: the debug line about summarised sources appears with
#      --max-sources 8 and does not appear with the default sizes.
#   7. A flood with a forged source per packet overflows a 4,096 entry table,
#      and the sensor keeps producing windows with entropy of at least 0.9, no
#      loss and a bounded source count.
#   8. Stage 2 accepts the frames (no refused frame in its log).
#
# The service is started again when the script ends.
#
# Usage: bash scripts/validate_v13_sketch.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, FLOOD_SECS
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
FLOOD_SECS="${FLOOD_SECS:-30}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

restore() { gw 'pkill -x ddos_stage1 2>/dev/null; sleep 1; systemctl start ddos-stage1' >/dev/null 2>&1; }
stop_flood() { atk "pkill hping3 2>/dev/null; true" >/dev/null 2>&1; }
trap "stop_flood; restore" EXIT

WORK=/root/v13_validation
MARK="$(gw 'date "+%Y-%m-%d %H:%M:%S"')"

gw "rm -rf $WORK; mkdir -p $WORK; systemctl stop ddos-stage1; sleep 1; cp /var/lib/ddos_stage1/baselines.json $WORK/baseline.json" \
    || { echo "could not prepare the gateway" >&2; exit 2; }

# run NAME BACKEND EXTRA_FLAGS: start the sensor, flood, stop it.
run() {
    local name="$1" backend="$2" extra="$3"
    gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
        TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
        cp $WORK/baseline.json $WORK/baseline_$name.json
        RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --egress-interface enp3s0 \
            \$DEPLOY \$TUNING --capture-mode $backend --baseline-path $WORK/baseline_$name.json \
            --baseline-ttl-secs 2592000 $extra > $WORK/$name.log 2>&1 &
        sleep 8"
    atk "pkill hping3 2>/dev/null; true"
    atk "timeout $((FLOOD_SECS + 5)) /root/attack_mp /root/targets.txt /root/source.txt $FLOOD_SECS >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
    gw "sleep 3; pkill -x ddos_stage1; sleep 2"
}

run kdefault kernel ""
run ksmall kernel "--max-sources 8"
run pdefault pcap ""
# The libpcap table is per protected host and the kernel table is shared by all
# of them, so the libpcap run needs a smaller cap to fill it.
run psmall pcap "--max-sources 2"

# A flood with a forged source per packet. The lab's hping3 floods reach about
# 18,000 distinct sources per window, so the table is cut to 4,096 to overflow.
gw "DEPLOY=\$(sed -n 's/^FLOD_DEPLOY_FLAGS=//p' /etc/ddos_stage1/deploy.env)
    TUNING=\$(sed -n 's/^FLOD_TUNING=//p' /etc/ddos_stage1/tuning.env)
    cp $WORK/baseline.json $WORK/baseline_kspoof.json
    RUST_LOG=debug nohup /usr/local/bin/ddos_stage1 --interface enp2s0 --egress-interface enp3s0 \
        \$DEPLOY \$TUNING --capture-mode kernel --baseline-path $WORK/baseline_kspoof.json \
        --baseline-ttl-secs 2592000 --max-sources 4096 > $WORK/kspoof.log 2>&1 &
    sleep 8"
atk "pkill hping3 2>/dev/null; true"
atk "timeout $((FLOOD_SECS + 5)) /usr/local/bin/attack_rand_spoof /root/targets.txt $FLOOD_SECS fixed 2 >/dev/null 2>&1; pkill hping3 2>/dev/null; true"
gw "sleep 3; pkill -x ddos_stage1; sleep 2"

ANALYSIS=$(cat <<'EOF'
import re, sys, json, statistics
def windows(path):
    out = []
    for line in open(path, errors="replace"):
        m = re.search(r"Window #(\d+)\[victim=([^\]]+)\]: r=([0-9.]+) pps \| h=([0-9.]+) bits \| loss=([0-9.]+)", line)
        if m:
            out.append((float(m.group(3)), float(m.group(4)), float(m.group(5))))
    return out
def flood(ws):
    # Windows with traffic: at least a tenth of the busiest window's rate.
    if not ws:
        return []
    top = max(w[0] for w in ws)
    return [w for w in ws if w[0] >= 0.1 * top]
res = {}
d = sys.argv[1]
for name in ("kdefault", "ksmall", "pdefault", "psmall"):
    f = flood(windows(d + "/" + name + ".log"))
    res[name + "_windows"] = len(f)
    res[name + "_entropy"] = statistics.median(w[1] for w in f) if f else None
    res[name + "_loss"] = statistics.median(w[2] for w in f) if f else None
    text = open(d + "/" + name + ".log", errors="replace").read()
    res[name + "_summarised"] = text.count("sources passed the exact table")
    res[name + "_loaded"] = "XDP attached" in text or name.startswith("p")
status = [l for l in open(d + "/ksmall.log", errors="replace") if "Kernel: status" in l]
srcs = [int(re.search(r"sources=(\d+)", l).group(1)) for l in status]
res["ksmall_peak_sources"] = max(srcs) if srcs else None
sp = windows(d + "/kspoof.log")
spf = flood(sp)
res["kspoof_windows"] = len(spf)
res["kspoof_entropy"] = statistics.median(w[1] for w in spf) if spf else None
res["kspoof_loss"] = statistics.median(w[2] for w in spf) if spf else None
text = open(d + "/kspoof.log", errors="replace").read()
res["kspoof_table_full"] = text.count("exact source table is full")
status = [l for l in text.splitlines() if "Kernel: status" in l]
srcs = [int(re.search(r"sources=(\d+)", l).group(1)) for l in status]
res["kspoof_peak_sources"] = max(srcs) if srcs else None
res["kspoof_status_lines"] = len(status)
print(json.dumps(res))
EOF
)

OUT="$(gw "python3 -I - $WORK" <<<"$ANALYSIS")"
echo "$OUT"
field() { python3 -I -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else v)' "$OUT" "$1"; }

loaded="$(field ksmall_loaded)"
[ "$loaded" = "True" ]
result "The sensor loads the object with the sketch maps ($loaded)" "$?"

peak="$(field ksmall_peak_sources)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] != "" and int(sys.argv[1]) <= 8 + 1024 else 1)' "$peak"
result "A full exact table keeps the distinct source count bounded (peak $peak, bound 1032)" "$?"

kloss="$(field ksmall_loss)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] != "" and float(sys.argv[1]) < 0.01 else 1)' "$kloss"
result "A full exact table is not reported as loss (median loss $kloss)" "$?"

ke="$(field kdefault_entropy)"; kse="$(field ksmall_entropy)"
python3 -I -c 'import sys; sys.exit(0 if "" not in sys.argv[1:3] and abs(float(sys.argv[1]) - float(sys.argv[2])) < 0.1 else 1)' "$ke" "$kse"
result "Kernel entropy with the sketch matches the exact run (exact $ke, sketch $kse)" "$?"

pe="$(field pdefault_entropy)"; pse="$(field psmall_entropy)"
python3 -I -c 'import sys; sys.exit(0 if "" not in sys.argv[1:3] and abs(float(sys.argv[1]) - float(sys.argv[2])) < 0.1 else 1)' "$pe" "$pse"
result "libpcap entropy with the sketch matches the exact run (exact $pe, sketch $pse)" "$?"

sk="$(field ksmall_summarised)"; sd="$(field kdefault_summarised)"; sp="$(field psmall_summarised)"
python3 -I -c 'import sys; sys.exit(0 if int(sys.argv[1]) > 0 and int(sys.argv[2]) == 0 and int(sys.argv[3]) > 0 else 1)' "$sk" "$sd" "$sp"
result "The sketch is used only when the table is full (kernel $sk, default $sd, libpcap $sp windows)" "$?"

sw="$(field kspoof_windows)"; se="$(field kspoof_entropy)"; sl="$(field kspoof_loss)"; speak="$(field kspoof_peak_sources)"; sfull="$(field kspoof_table_full)"
python3 -I -c 'import sys; w, e, l, p, f = int(sys.argv[1] or 0), float(sys.argv[2] or 0), float(sys.argv[3] or 1), int(sys.argv[4] or 10**9), int(sys.argv[5] or 0); sys.exit(0 if w >= 20 and e >= 0.9 and l < 0.01 and p <= 4096 + 1024 and f > 0 else 1)' "$sw" "$se" "$sl" "$speak" "$sfull"
result "A forged source per packet overflows a 4,096 entry table and the sensor keeps measuring ($sw windows, entropy $se, loss $sl, peak $speak sources, table full $sfull times)" "$?"

restore
sleep 8
refused="$(gw "journalctl -u ddos-stage2 --since '$MARK' --no-pager 2>/dev/null | grep -ci 'refus\|wrong protocol\|unexpected version'" || true)"
[ "${refused:-0}" -eq 0 ]
result "Stage 2 accepts the frames (refused frames in its log: ${refused:-0})" "$?"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 8 ]
