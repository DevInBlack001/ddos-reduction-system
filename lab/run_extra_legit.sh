#!/bin/bash
# Standalone extra capture: Normal and Flash Crowd sessions using the
# UDP-capable normal_mix/nat_crowd, so legitimate traffic's own proto_ratio
# shows real variance instead of a flat 1.0 (every prior session's
# legitimate traffic was pure curl/HTTP). nat_crowd_dense is deliberately
# left untouched: it exists specifically to test whether a completed TCP
# handshake is the one signal left once rate/dominance already match a
# concentrated flood, and diluting that wasn't a call to make unilaterally.
#
# Usage: ./run_extra_legit.sh [path/to/lab.conf]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
if [[ ! -f "$CONF" ]]; then
    echo "No config at $CONF." >&2
    exit 1
fi
# shellcheck source=/dev/null
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
REMOTE_TRAIN_CSV="/root/extra_legit_training.csv"
CSV_OUT="$SCRIPT_DIR/extra_legit_training.csv"

gw()      { ssh -i "$GW_KEY" -o ConnectTimeout=10 "$GW_HOST" "$@"; }
crowd()   { ssh -i "$CROWD_KEY" -o ConnectTimeout=10 "$CROWD_HOST" "$@"; }
victim()  { ssh -i "$VICTIM_KEY" -o ConnectTimeout=10 "$VICTIM_HOST" "$@"; }

log() { echo "[$(date +%H:%M:%S)] $*"; }

push_scripts() {
    log "pushing updated generator scripts to crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/nat_crowd "$TRAFFIC_GEN_DIR"/scenarios/normal_mix "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/nat_crowd /usr/local/bin/normal_mix'
}

setup_fixtures() {
    log "writing targets/source files and aliases on crowd host"
    crowd '
        IFACE=$(ip -4 route show default | awk "{print \$5; exit}")
        BASE_IP=$(ip -4 addr show "$IFACE" | awk "/inet /{print \$2; exit}" | cut -d/ -f1)
        PREFIX=$(echo "$BASE_IP" | cut -d. -f1-3)
        rm -f /tmp/legit_source_ips.txt
        for i in $(seq 200 229); do
            ip addr add "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true
            echo "${PREFIX}.${i}" >> /tmp/legit_source_ips.txt
        done
        echo "legit aliases: $(wc -l < /tmp/legit_source_ips.txt)"
    '
    crowd "echo '${VICTIM_IP}:${VICTIM_PORT}' > /tmp/targets.txt"
    log "starting a plain HTTP listener on the victim host (port ${VICTIM_PORT})"
    victim "pkill -f 'nc -l' 2>/dev/null
            nohup sh -c 'while true; do printf \"HTTP/1.1 200 OK\r\n\r\nok\" | nc -l -p ${VICTIM_PORT}; done' >/root/nc_http.log 2>&1 &"
}

teardown_fixtures() {
    crowd '
        IFACE=$(ip -4 route show default | awk "{print \$5; exit}")
        BASE_IP=$(ip -4 addr show "$IFACE" | awk "/inet /{print \$2; exit}" | cut -d/ -f1)
        PREFIX=$(echo "$BASE_IP" | cut -d. -f1-3)
        for i in $(seq 200 229); do ip addr del "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true; done
    '
    victim "pkill -f 'nc -l' 2>/dev/null" || true
}

start_stage1() {
    local label="$1"
    gw "pkill -x ddos_stage1 2>/dev/null; sleep 1
        rm -f /var/lib/ddos_stage1/baselines.json
        nohup /usr/local/bin/ddos_stage1 --interface '${GW_INGRESS_IFACE}' --egress-interface '${GW_EGRESS_IFACE}' \
            --victim-ips '${VICTIM_IP}' --label ${label} --train-csv '${REMOTE_TRAIN_CSV}' \
            --capture-mode kernel ${STAGE1_TUNING} > /root/extra_session.log 2>&1 &"
    sleep 2
}

stop_stage1() { gw "pkill -x ddos_stage1 2>/dev/null" || true; sleep 2; }
wait_warmup() { log "warming up (${WARMUP_S:-260}s)..."; sleep "${WARMUP_S:-260}"; }

session_normal() {
    local n="$1" profile="$2"
    log "=== Extra Normal session $n (profile=$profile) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/legit_source_ips.txt 400 $profile >/root/normal_session.log 2>&1 &"
    wait_warmup
    log "capturing normal traffic (120s)..."
    sleep 120
    crowd 'pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    stop_stage1
}

session_flash_crowd() {
    local n="$1" rate="$2"
    log "=== Extra Flash Crowd session $n (nat_crowd, rate=$rate) ==="
    start_stage1 0
    wait_warmup
    crowd "nohup /usr/local/bin/nat_crowd /tmp/targets.txt /tmp/legit_source_ips.txt 150 $rate >/root/crowd_session.log 2>&1 &"
    sleep 25
    gw 'echo 1 | tee /run/ddos_stage1/train_label' || true
    sleep 90
    gw 'echo 0 | tee /run/ddos_stage1/train_label' || true
    crowd 'pkill -9 -f nat_crowd 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    sleep 20
    stop_stage1
    sleep 20
}

log "=== setup ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

session_normal 1 2
session_normal 2 3
session_flash_crowd 1 15
session_flash_crowd 2 15

log "=== extra legit capture complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
