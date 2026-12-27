#!/usr/bin/env bash
# =============================================================================
# validate_v12_loss.sh: check that Stage 1 measures receive path loss and acts
# on it (V12).
# =============================================================================
#
# The gateway's sensor service is stopped, and the sensor is started by hand
# for each run against a copy of its saved baseline, so the service's own
# baseline and settings are untouched. The attacker VM floods the protected
# network from many source addresses while the sensor logs each window.
#
# Runs:
#   1. Kernel backend with the default map sizes: loss stays near zero.
#   2. libpcap backend with the default buffer: the status line must carry the
#      kernel's received and dropped counters, and received must grow while
#      the flood runs.
#   3. libpcap backend with --pcap-buffer-kib 64, to force real drops, so
#      windows must report loss above the quarantine ratio.
#   4. The same small buffer with the correction off.
#   5. The small buffer again, for the status line check.
#
# Since V13 a full kernel source table is summarised by a sketch and is no
# longer reported as loss (see validate_v13_sketch.sh), so the loss handling
# checks below use real libpcap drops.
#
# Checks, each PASS or FAIL:
#   1. With the default map sizes the median window loss is under 0.01 and at
#      most 2% of windows reach the quarantine ratio (0.10). The sensor reads
#      the packet counters and the source histogram a moment apart, so a
#      window where the rate changes sharply can read a little loss.
#   2. Real libpcap drops are reported as loss above the quarantine ratio.
#   3. A window over the quarantine ratio does not raise an entropy flag.
#   4. A window over the quarantine ratio leaves the learned mean rate where
#      it was.
#   5. The mean rate of lossy windows is more than 1.3 times what the same
#      flood reads with --loss-max-correction 1.0 (correction off).
#   6. The libpcap status line reports received packets, and they grow.
#   7. A 64 KiB libpcap buffer makes the kernel drop packets, the dropped
#      counter grows, and the windows report that loss.
#   8. Stage 2 accepts the version 3 frames (no refused frame in its log).
#
# The service is started again when the script ends.
#
# Usage: bash scripts/validate_v12_loss.sh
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

WORK=/root/v12_validation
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

run default kernel ""
run pcap pcap ""
run small pcap "--pcap-buffer-kib 64"
run nocorr pcap "--pcap-buffer-kib 64 --loss-max-correction 1.0"
run pcapdrop pcap "--pcap-buffer-kib 64"

ANALYSIS=$(cat <<'EOF'
import re, sys, json
quarantine = 0.10
def windows(path):
    out = {}
    for line in open(path, errors="replace"):
        m = re.search(r"Window #(\d+)\[victim=([^\]]+)\]: r=([0-9.]+) pps \| h=([0-9.]+) bits \| loss=([0-9.]+)", line)
        if not m:
            continue
        mu = re.search(r"μ_r=([0-9.]+)", line)
        out[(int(m.group(1)), m.group(2))] = {
            "r": float(m.group(3)), "loss": float(m.group(5)), "mu_r": float(mu.group(1)) if mu else None}
    flags = {}
    for line in open(path, errors="replace"):
        m = re.search(r"ANOMALY window (\d+) \[victim=([^\]]+)\] \| flags=0x([0-9a-f]+)", line)
        if m:
            flags[(int(m.group(1)), m.group(2))] = int(m.group(3), 16)
    return out, flags

res = {}
d, _ = windows(sys.argv[1] + "/default.log")
res["default_max_loss"] = max([w["loss"] for w in d.values()] or [0.0])
dl = sorted(w["loss"] for w in d.values())
res["default_median_loss"] = dl[len(dl) // 2] if dl else None
res["default_over_quarantine"] = sum(1 for x in dl if x > quarantine)
res["default_windows"] = len(d)
s, flags = windows(sys.argv[1] + "/small.log")
lossy = {k: w for k, w in s.items() if w["loss"] > quarantine}
res["small_lossy_windows"] = len(lossy)
res["small_max_loss"] = max([w["loss"] for w in s.values()] or [0.0])
res["lossy_entropy_flags"] = sum(1 for k in lossy if flags.get(k, 0) & 0x02)
mus = [w["mu_r"] for k, w in sorted(lossy.items()) if w["mu_r"] is not None]
res["lossy_mu_spread"] = (max(mus) - min(mus)) if mus else None
res["lossy_mean_rate"] = (sum(w["r"] for w in lossy.values()) / len(lossy)) if lossy else None
n, _ = windows(sys.argv[1] + "/nocorr.log")
nl = [w["r"] for w in n.values() if w["loss"] > quarantine]
res["uncorrected_mean_rate"] = (sum(nl) / len(nl)) if nl else None
def counters(name):
    status = [l for l in open(sys.argv[1] + "/" + name + ".log", errors="replace")
              if "Capture: status" in l and "kernel_received=" in l and "interface=enp2s0" in l]
    recv = [int(re.search(r"kernel_received=(\d+)", l).group(1)) for l in status]
    drop = [int(re.search(r"kernel_dropped=(\d+)", l).group(1)) for l in status if "kernel_dropped=" in l]
    return recv, drop
recv, drop = counters("pcap")
res["pcap_status_lines"] = len(recv)
res["pcap_received_first"] = recv[0] if recv else None
res["pcap_received_last"] = recv[-1] if recv else None
res["pcap_dropped_last"] = drop[-1] if drop else None
recv2, drop2 = counters("pcapdrop")
pd, _ = windows(sys.argv[1] + "/pcapdrop.log")
res["pcapdrop_dropped_last"] = drop2[-1] if drop2 else None
res["pcapdrop_max_loss"] = max([w["loss"] for w in pd.values()] or [0.0])
rows = []
for name in ("default", "small", "nocorr", "pcap", "pcapdrop"):
    ws, _ = windows(sys.argv[1] + "/" + name + ".log")
    for (num, victim), w in sorted(ws.items()):
        rows.append([name, num, victim, w["loss"], w["r"]])
res["rows"] = rows
print(json.dumps(res))
EOF
)

OUT="$(gw "python3 -I - $WORK" <<<"$ANALYSIS")"
echo "$OUT"

mkdir -p "$REPO/benchmark-live-results"
python3 -I -c '
import csv, json, sys
rows = json.loads(sys.argv[1]).get("rows", [])
with open(sys.argv[2], "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["run", "window", "victim", "loss", "rate_pps"])
    w.writerows(rows)
' "$OUT" "$REPO/benchmark-live-results/v12_loss_windows.csv"
echo "Per window results written to benchmark-live-results/v12_loss_windows.csv"

field() { python3 -I -c 'import json,sys; v=json.loads(sys.argv[1]).get(sys.argv[2]); print("" if v is None else v)' "$OUT" "$1"; }

dmax="$(field default_max_loss)"; dwin="$(field default_windows)"; dmed="$(field default_median_loss)"; dover="$(field default_over_quarantine)"
python3 -I -c 'import sys; w, med, over = int(sys.argv[1] or 0), float(sys.argv[2] or 1), int(sys.argv[3] or 99); sys.exit(0 if w > 5 and med < 0.01 and over <= 0.02 * w else 1)' "$dwin" "$dmed" "$dover"
result "Loss stays low with the default map sizes (median $dmed, max $dmax, $dover of $dwin windows over 0.10)" "$?"

lwin="$(field small_lossy_windows)"; smax="$(field small_max_loss)"
python3 -I -c 'import sys; sys.exit(0 if int(sys.argv[1] or 0) >= 3 else 1)' "$lwin"
result "Real libpcap drops are reported as loss above 0.10 ($lwin windows, max loss $smax)" "$?"

eflags="$(field lossy_entropy_flags)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] == "0" and int(sys.argv[2] or 0) >= 3 else 1)' "$eflags" "$lwin"
result "A window over the quarantine ratio raises no entropy flag ($eflags flagged)" "$?"

spread="$(field lossy_mu_spread)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] != "" and float(sys.argv[1]) < 0.5 else 1)' "$spread"
result "Lossy windows leave the learned mean rate where it was (spread $spread pps)" "$?"

lrate="$(field lossy_mean_rate)"; urate="$(field uncorrected_mean_rate)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] != "" and sys.argv[2] != "" and float(sys.argv[1]) > 1.3 * float(sys.argv[2]) else 1)' "$lrate" "$urate"
result "The rate of lossy windows is scaled up for the loss (corrected $lrate pps, uncorrected $urate pps)" "$?"

pfirst="$(field pcap_received_first)"; plast="$(field pcap_received_last)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] != "" and int(sys.argv[2]) > int(sys.argv[1]) else 1)' "$pfirst" "$plast"
result "The libpcap status line reports received packets, and they grow ($pfirst to $plast)" "$?"

pdrop="$(field pcapdrop_dropped_last)"; pmax="$(field pcapdrop_max_loss)"
python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] != "" and int(sys.argv[1]) > 0 and float(sys.argv[2]) > 0 else 1)' "$pdrop" "$pmax"
result "A small libpcap buffer drops packets and the windows report the loss ($pdrop dropped, max loss $pmax)" "$?"

restore
sleep 8
refused="$(gw "journalctl -u ddos-stage2 --since '$MARK' --no-pager 2>/dev/null | grep -ci 'refus\|wrong protocol\|unexpected version'" || true)"
[ "${refused:-0}" -eq 0 ]
result "Stage 2 accepts the version 3 frames (refused frames in its log: ${refused:-0})" "$?"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 8 ]
