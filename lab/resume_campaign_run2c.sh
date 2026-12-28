#!/bin/bash
# Resumes campaign run #2 a third time, from DDoS session 3 through all
# 18 DDoS sessions, after battery_watch.sh's own bug paused a healthy run
# on 2026-12-10: it read BAT0/status alone, which this laptop reports as
# "Not charging" once topped off near full while still on AC, identical
# to "actually unplugged" if read alone (fixed in battery_watch.sh to key
# off AC/online instead). Sessions 1-18 Normal, 1-18 Flash Crowd, and
# DDoS sessions 1-2 already completed cleanly before the pause; DDoS
# session 3 only logged its header and started warming up before being
# killed, no traffic sent and no label set, so it is incomplete, not
# contaminated, and is safe to just run again. Like the resumes before
# it, this does NOT call setup_fixtures, which would wipe the remote CSV
# this run has already written; it rebuilds the rest of that state by
# hand instead. Kept as a recovery tool, run from Lab Control, for resuming an interrupted run.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
CSV_OUT="${2:-$SCRIPT_DIR/campaign_training_run2.csv}"

source "$SCRIPT_DIR/campaign/common.sh"
source "$SCRIPT_DIR/campaign/ddos.sh"

log "=== resuming campaign run #2 (third time) from DDoS session 3 ==="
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

if [[ "$STRUCTURE_FOCUS" == "1" ]]; then
    session_ddos 3 concentrated_low_rate "$(rand_range 75 105) 1 $(rand_range 10 20)"
else
    session_ddos 3 pulse_flood "$(rand_range 75 105) $(rand_range 6 10) $(rand_range 15 25)"
fi
session_ddos 4 proto_shift "$(rand_range 75 105) $(rand_range 22 38)"
session_ddos 5 port_fixed_flood "$(rand_range 75 105) $(rate_arg 80 60 100)"
session_ddos 6 fingerprint_chaos "$(rand_range 75 105) $(rate_arg 40 30 50)"

session_ddos 7 slowloris "$(rand_range 60 180) $(rand_range 100 200)"
session_ddos 8 low_and_slow "$(jitter 90) $(rate_arg 20 15 25)"
session_ddos 9 low_and_slow "$(jitter 90) $(rate_arg 20 15 25)"
session_ddos 10 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
session_ddos 11 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
session_ddos 12 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
session_ddos 13 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
session_ddos 14 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
session_ddos 15 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
session_ddos 16 concentrated_flood "$(jitter 90) 1"
session_ddos 17 concentrated_low_rate "$(jitter 90) 2 $(rate_arg 20 15 30)"
session_ddos 18 concentrated_low_rate "$(jitter 90) 3 $(rate_arg 18 10 25)"

log "=== campaign complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
