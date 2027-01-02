#!/bin/bash
# Captures the V16 training data: every capture campaign in order, once per
# capture backend, each into its own CSV. A campaign that fails is recorded and
# the run goes on to the next, so one bad session does not cost the whole night.
#
# Usage: ./run_dataset_campaigns.sh [path/to/lab.conf] [output_dir]
# Environment (optional):
#   BACKENDS            backends to capture, in order (default: kernel pcap)
#   KERNEL_CAMPAIGNS    campaigns for the kernel backend (default: all ten)
#   PCAP_CAMPAIGNS      campaigns for the libpcap backend (default: the four that
#                       carry the flow and protocol columns)
# A campaign name is the script name without run_ and _campaign.sh, for example
# flow_state for run_flow_state_campaign.sh ("campaign" is run_campaign.sh itself).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
if [[ ! -f "$CONF" ]]; then
    echo "No config at $CONF. Copy lab.conf.example to lab.conf and fill in your lab's addresses first." >&2
    exit 1
fi
OUT_DIR="${2:-$SCRIPT_DIR/dataset_v16_$(date -u +%Y%m%d)}"
mkdir -p "$OUT_DIR"

BACKENDS="${BACKENDS:-kernel pcap}"
# A file named backends in the output folder overrides the list, so a run that is already
# chained can change it before the backend loop starts.
[[ -f "$OUT_DIR/backends" ]] && BACKENDS="$(head -n 1 "$OUT_DIR/backends")"
KERNEL_CAMPAIGNS="${KERNEL_CAMPAIGNS:-campaign flow_state protocol mixed nat_mixed probe_mix ttl ttl_mixed spoof balance}"
PCAP_CAMPAIGNS="${PCAP_CAMPAIGNS:-campaign flow_state protocol nat_mixed}"

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

script_for() {
    if [[ "$1" == campaign ]]; then echo "$SCRIPT_DIR/run_campaign.sh"; else echo "$SCRIPT_DIR/run_$1_campaign.sh"; fi
}

SUMMARY="$OUT_DIR/summary.tsv"
printf 'backend\tcampaign\tstatus\tcsv\n' > "$SUMMARY"

for backend in $BACKENDS; do
    case "$backend" in
        kernel) list="$KERNEL_CAMPAIGNS" ;;
        pcap)   list="$PCAP_CAMPAIGNS" ;;
        *) echo "Unknown backend: $backend" >&2; exit 2 ;;
    esac
    run_conf="$OUT_DIR/lab_${backend}.conf"
    { cat "$CONF"; echo "CAPTURE_MODE=\"$backend\""; } > "$run_conf"
    for name in $list; do
        script="$(script_for "$name")"
        csv="$OUT_DIR/${backend}_${name}.csv"
        if [[ ! -x "$script" ]]; then
            log "$backend $name: no script $script"
            printf '%s\t%s\tmissing\t-\n' "$backend" "$name" >> "$SUMMARY"
            continue
        fi
        log "=== $backend: $name ==="
        if bash "$script" "$run_conf" "$csv"; then
            status=done
        else
            status=failed
        fi
        rows=0
        [[ -f "$csv" ]] && rows=$(( $(wc -l < "$csv") - 1 ))
        log "$backend $name: $status, $rows rows"
        printf '%s\t%s\t%s\t%s\n' "$backend" "$name" "$status" "$csv" >> "$SUMMARY"
    done
done

log "DATASET RUN END, summary in $SUMMARY"
cat "$SUMMARY"
