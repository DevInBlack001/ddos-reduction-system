#!/bin/bash
# Resumes campaign run #2 a second time, from Flash Crowd session 18
# through all 18 DDoS sessions, after the host machine itself restarted
# on 2026-12-10 (not just a process dying: all four lab VMs were shut off
# by the restart and had to be started again with virsh). Sessions 1-18
# Normal and 1-17 Flash Crowd already completed cleanly before the
# restart; session 18 only logged its header and started warming up
# before being killed, no traffic sent and no label set, so it is simply
# incomplete, not contaminated, and is safe to just run again. Like
# resume_campaign_run2.sh before it, this does NOT call setup_fixtures,
# which would wipe the remote CSV this run has already written; it
# rebuilds the rest of that state by hand instead, since a fresh VM boot
# clears /tmp and every IP alias the same way the previous resume's own
# teardown did. Kept as a recovery tool, run from Lab Control, for resuming an interrupted run.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
CSV_OUT="${2:-$SCRIPT_DIR/campaign_training_run2.csv}"

source "$SCRIPT_DIR/campaign/common.sh"
source "$SCRIPT_DIR/campaign/flash_crowd.sh"
source "$SCRIPT_DIR/campaign/ddos.sh"

log "=== resuming campaign run #2 (second time) from Flash Crowd session 18 ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts

log "rebuilding fixtures without touching the remote CSV"
attacker "echo '${VICTIM_IP}:${VICTIM_PORT}' > /tmp/targets.txt
          seq 1 254 | shuf | head -120 | awk '{print \"198.51.100.\"\$1}' > /tmp/source_ips.txt"
crowd '
    IFACE=$(ip -4 route show default | awk "{print \$5; exit}")
    BASE_IP=$(ip -4 addr show "$IFACE" | awk "/inet /{print \$2; exit}" | cut -d/ -f1)
    PREFIX=$(echo "$BASE_IP" | cut -d. -f1-3)
    rm -f /tmp/fc_source_ips.txt /tmp/normal_source_ips.txt
    for i in $(seq 120 169); do
        ip addr add "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true
        echo "${PREFIX}.${i}" >> /tmp/fc_source_ips.txt
    done
    for i in $(seq 170 199); do
        ip addr add "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true
        echo "${PREFIX}.${i}" >> /tmp/normal_source_ips.txt
    done
'
crowd "echo '${VICTIM_IP}:${VICTIM_PORT}' > /tmp/targets.txt"
victim "pkill -f 'nc -l' 2>/dev/null"
victim "nohup nc -lk -p ${VICTIM_PORT} -e /root/http_response.sh >/root/nc_http.log 2>&1 &"

session_flash_crowd 18 wide_crowd_surge "$(rate_arg 25 20 30) 0"

run_ddos_sessions

log "=== campaign complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
