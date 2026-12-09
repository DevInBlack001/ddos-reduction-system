#!/bin/bash
# Standalone extra capture: 3 repeats of concentrated_flood, the one DDoS
# scenario in this set that is genuinely low-entropy (few fixed sources,
# no spoofing diversity), so entropy gets real separating power instead of
# being diluted by the other scenarios' deliberate high-entropy spoofing.
#
# Usage: ./run_extra_entropy.sh [path/to/lab.conf]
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
REMOTE_TRAIN_CSV="/root/extra_entropy_training.csv"
CSV_OUT="$SCRIPT_DIR/extra_entropy_training.csv"

gw()       { ssh -i "$GW_KEY" -o ConnectTimeout=10 "$GW_HOST" "$@"; }
attacker() { ssh -i "$ATTACKER_KEY" -o ConnectTimeout=10 "$ATTACKER_HOST" "$@"; }
victim()   { ssh -i "$VICTIM_KEY" -o ConnectTimeout=10 "$VICTIM_HOST" "$@"; }

log() { echo "[$(date +%H:%M:%S)] $*"; }

push_scripts() {
    log "pushing concentrated_flood to attacker host"
    scp -i "$ATTACKER_KEY" "$TRAFFIC_GEN_DIR"/scenarios/concentrated_flood "$ATTACKER_HOST:/usr/local/bin/"
    attacker 'chmod +x /usr/local/bin/concentrated_flood'
}

setup_fixtures() {
    log "writing targets/source files on attacker host"
    attacker "echo '${VICTIM_IP}:${VICTIM_PORT}' > /tmp/targets.txt
              seq 1 254 | shuf | head -120 | awk '{print \"198.51.100.\"\$1}' > /tmp/source_ips.txt"
    log "starting a plain HTTP listener on the victim host (port ${VICTIM_PORT})"
    victim "pkill -f 'nc -l' 2>/dev/null
            nohup sh -c 'while true; do printf \"HTTP/1.1 200 OK\r\n\r\nok\" | nc -l -p ${VICTIM_PORT}; done' >/root/nc_http.log 2>&1 &"
}

teardown_fixtures() { victim "pkill -f 'nc -l' 2>/dev/null" || true; }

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
set_label()   { gw "echo $1 | tee /run/ddos_stage1/train_label"; }
wait_warmup() { log "warming up (${WARMUP_S:-260}s)..."; sleep "${WARMUP_S:-260}"; }

session_ddos() {
    local n="$1" script="$2" args="$3"
    log "=== Extra entropy session $n ($script) ==="
    start_stage1 0
    wait_warmup
    attacker "nohup /usr/local/bin/$script /tmp/targets.txt /tmp/source_ips.txt $args >/root/attack_session.log 2>&1 &"
    sleep 25
    set_label 2
    sleep 120
    set_label 0
    attacker "pkill -9 -f $script 2>/dev/null; pkill -9 hping3 2>/dev/null; sleep 1; pkill -9 hping3 2>/dev/null" || true
    sleep 20
    stop_stage1
    sleep 20
}

log "=== setup ==="
gw 'systemctl stop ddos-stage1' || true
push_scripts
setup_fixtures

session_ddos 1 concentrated_flood "90 1"
session_ddos 2 concentrated_flood "90 2"
session_ddos 3 concentrated_flood "90 3"

log "=== extra entropy capture complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
