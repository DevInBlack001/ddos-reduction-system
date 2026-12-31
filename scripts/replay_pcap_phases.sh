#!/usr/bin/env bash
# replay_pcap_phases.sh: replay the packets recorded by a benchmark run into the
# gateway and compare the verdicts with the recorded run.
#
# A run recorded with RECORD_PCAP=1 holds, per ingress interface, the packets
# the gateway received and a phase_manifest.tsv with the start and end of each
# phase. This script cuts each phase out of the recording (scripts/pcap_slice.py)
# and plays it onto the lab bridge that feeds the same gateway interface, with
# the recorded timing. Stage 2's verdict lines for that span are then compared
# with the recorded run (scripts/replay_compare.py), by count and by time window.
#
# Only the gateway has to be running: the attacker, crowd and victim machines
# can be off. The replay covers detection and enforcement. It cannot check
# latency, probe loss, throughput limits or what clients experience, because
# no client exists.
#
# The sensor must run in the capture mode of the recording and hold a warmed
# baseline. REPLAY_WARMUP=1 replays the recorded warm-up phase first (about 18
# minutes), so the sensor learns its baseline from the recorded traffic.
#
# Usage: bash scripts/replay_pcap_phases.sh RUN_DIR [PHASE ...]
#   RUN_DIR  a run folder of a benchmark session, for example
#            benchmark-live-results/session_X/kernel_run1 (holds pcap/)
#   PHASE    phases to replay and compare, default: normal flash_crowd attacker
# Environment (optional): GATEWAY_HOST, KEY_DIR, REPLAY_WARMUP (0), REPLAY_WORK
#   (scratch folder), REPLAY_TOLERANCE (0.35), REPLAY_FLOOR (5), REPLAY_WINDOW_S (10),
#   REPLAY_WINDOW_MATCH (0.7), REPLAY_WINDOW_FLOOR (1), GATEWAY_DOMAIN
#   (libvirt domain of the gateway, default fedora)
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY_DIR="${KEY_DIR:-$REPO/.lab-ssh}"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_KEY="${GATEWAY_KEY:-$KEY_DIR/192.168.15.3}"
GATEWAY_DOMAIN="${GATEWAY_DOMAIN:-fedora}"
REPLAY_WARMUP="${REPLAY_WARMUP:-0}"
WORK="${REPLAY_WORK:-$(mktemp -d)}"
VIRSH=(virsh -c qemu:///system)
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

RUN_DIR="${1:?usage: replay_pcap_phases.sh RUN_DIR [PHASE ...]}"
shift
IFS=', ' read -ra PHASES <<<"$*"
[ "${#PHASES[@]}" -gt 0 ] || PHASES=(normal flash_crowd attacker)

die() { echo "ERROR: $*" >&2; exit 2; }
gw() { ssh -n -i "$GATEWAY_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }

PCAP_DIR="$RUN_DIR/pcap"
MANIFEST="$PCAP_DIR/phase_manifest.tsv"
RESULTS="$RUN_DIR/../results.json"
[ -f "$MANIFEST" ] || die "no phase_manifest.tsv in $PCAP_DIR (was the run recorded with RECORD_PCAP=1?)"
[ -f "$RESULTS" ] || die "no results.json beside $RUN_DIR"
command -v tcpreplay >/dev/null || die "tcpreplay is not installed"
for p in "${PHASES[@]}"; do
    [[ "$p" =~ ^[A-Za-z0-9_]+$ ]] || die "invalid phase name: $p"
done

MODE="$(awk -F'\t' 'NR==2 {print $4}' "$MANIFEST")"
LIVE_MODE="$(gw "journalctl -u ddos-stage1 --no-pager -o cat | grep -a 'capture backend =' | tail -1" 2>/dev/null \
    | grep -aoE 'capture backend = (kernel|pcap)' | awk '{print $4}')"
[ "$LIVE_MODE" = "$MODE" ] || die "the recording is $MODE but the gateway sensor runs ${LIVE_MODE:-unknown}"

# The bridge that feeds a gateway interface: interface MAC, libvirt network, bridge.
bridge_for() {
    local iface="$1" mac net br
    [[ "$iface" =~ ^[A-Za-z0-9_.:-]+$ ]] || return 1
    mac="$(gw "cat /sys/class/net/$iface/address" 2>/dev/null)" || return 1
    net="$("${VIRSH[@]}" domiflist "$GATEWAY_DOMAIN" | awk -v m="$mac" 'tolower($5)==tolower(m) {print $3}')"
    [ -n "$net" ] || return 1
    br="$("${VIRSH[@]}" net-info "$net" | awk '/^Bridge:/ {print $2}')"
    [ -n "$br" ] || return 1
    echo "$br"
}

mapfile -t IFACES < <(python3 -I "$REPO/scripts/pcap_slice.py" --interfaces "$PCAP_DIR")
[ "${#IFACES[@]}" -gt 0 ] || die "no recorded interfaces in $PCAP_DIR"
declare -A BRIDGE
for i in "${IFACES[@]}"; do
    BRIDGE[$i]="$(bridge_for "$i")" || die "cannot find the lab bridge for gateway interface $i"
    echo "interface $i is fed by bridge ${BRIDGE[$i]}"
done

phase_times() { awk -F'\t' -v p="$1" '$1==p {print $2, $3}' "$MANIFEST"; }

replay_phase() {
    local phase="$1" compare="${2:-1}" times start end iface out rc slice_ok=0 outs=() ifs=()
    times="$(phase_times "$phase")"
    [ -n "$times" ] || { echo "FAIL  $phase: not in the manifest"; return 1; }
    read -r start end <<<"$times"
    for iface in "${IFACES[@]}"; do
        out="$WORK/${phase}_${iface}.pcap"
        python3 -I "$REPO/scripts/pcap_slice.py" "$PCAP_DIR" "$iface" "$start" "$end" "$out" >"$WORK/${phase}_${iface}.slice.log" 2>&1
        rc=$?
        if [ "$rc" = 0 ]; then
            outs+=("$out")
            ifs+=("$iface")
            slice_ok=1
        elif [ "$rc" != 1 ]; then
            echo "FAIL  $phase: the recording of $iface is damaged ($(tail -1 "$WORK/${phase}_${iface}.slice.log"))"
            return 1
        fi
    done
    [ "$slice_ok" = 1 ] || { echo "FAIL  $phase: no packets recorded in the phase"; return 1; }
    local t0 t1 pids=() failed=0 i
    t0="$(gw 'date -u +%s')"
    for i in "${!outs[@]}"; do
        tcpreplay --intf1="${BRIDGE[${ifs[$i]}]}" "${outs[$i]}" > "$WORK/${phase}_${ifs[$i]}.log" 2>&1 &
        pids+=($!)
    done
    for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
    sleep 6
    t1="$(gw 'date -u +%s')"
    if [ "$failed" != 0 ]; then
        echo "FAIL  $phase: tcpreplay reported an error, see $WORK/${phase}_*.log"
        return 1
    fi
    [ "$compare" = 1 ] || return 0
    local verdicts blocks
    verdicts="$(gw "journalctl -u ddos-stage2 --since @$t0 --until @$t1 --no-pager -o cat | grep -acF -e 'Class-2 window' -e 'Class-2 verdict but no active flow data'")"
    blocks="$(gw "journalctl -u ddos-stage2 --since @$t0 --until @$t1 --no-pager -o cat | grep -acF 'MITIGATION TRIGGERED: Blocked'")"
    local count_rc=0 window_rc=0
    python3 -I "$REPO/scripts/replay_compare.py" "$RESULTS" "$MODE" "$phase" "${verdicts:-0}" "${blocks:-0}" || count_rc=$?
    # By time window: when the verdicts fell, not only how many.
    gw "journalctl -u ddos-stage2 --since @$t0 --until @$t1 --no-pager -o short-unix | grep -aF -e 'Class-2 window' -e 'Class-2 verdict but no active flow data' | cut -d' ' -f1" > "$WORK/${phase}_verdict_epochs.txt" 2>/dev/null
    python3 -I "$REPO/scripts/replay_compare.py" --windows "$RUN_DIR/stage2.log" "$MANIFEST" "$phase" \
        "$WORK/${phase}_verdict_epochs.txt" "$t0" || window_rc=$?
    [ "$count_rc" = 0 ] && [ "$window_rc" = 0 ]
}

STATUS=0
if [ "$REPLAY_WARMUP" = "1" ]; then
    echo "Replaying the recorded warm-up phase"
    replay_phase warmup 0 || die "the warm-up replay failed, so the baseline is not valid"
fi
for phase in "${PHASES[@]}"; do
    echo "Replaying $phase"
    replay_phase "$phase" || STATUS=1
done
echo "Slices and tcpreplay logs: $WORK"
exit "$STATUS"
