#!/bin/bash
# Captures a batch of labelled training sessions against a real lab network:
# Normal, Flash Crowd, and DDoS, each restarting Stage 1 fresh so every
# session draws its own independent baseline (see docs/training.md).
#
# Deliberately varies every feature the classifier reads, not just rate and
# protocol: source spread, TTL, source port, TCP window/fingerprint, and
# burst shape all move across the DDoS sessions, and two of the Flash Crowd
# sessions are built to sit in the same rate/entropy/dominance range as the
# DDoS sessions, so only the structural signals (fingerprint diversity,
# source port entropy) still tell them apart.
#
# Includes repeats of the structural-signal scenarios (concentrated_flood for
# entropy, extra low_and_slow/port_fixed_flood passes for TTL variance, extra
# fingerprint_chaos passes for fingerprint diversity) and extra Normal/Flash
# Crowd sessions, so these do not need separate capture runs merged in by
# hand afterward. Every rate, duration, and burst-shape argument is drawn
# from a random range or jittered around its sweep point: no two runs of
# this script, and no two sessions within one run, should share a traffic
# fingerprint.
#
# Usage: ./run_campaign.sh [path/to/lab.conf]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONF="${1:-$SCRIPT_DIR/lab.conf}"
if [[ ! -f "$CONF" ]]; then
    echo "No config at $CONF. Copy lab.conf.example to lab.conf and fill in your lab's addresses first." >&2
    exit 1
fi
# shellcheck source=/dev/null
source "$CONF"

TRAFFIC_GEN_DIR="$(cd "$SCRIPT_DIR/../traffic-gen" && pwd)"
CSV_OUT="${2:-$SCRIPT_DIR/campaign_training.csv}"

gw()      { ssh -i "$GW_KEY" -o ConnectTimeout=10 "$GW_HOST" "$@"; }
attacker() { ssh -i "$ATTACKER_KEY" -o ConnectTimeout=10 "$ATTACKER_HOST" "$@"; }
crowd()   { ssh -i "$CROWD_KEY" -o ConnectTimeout=10 "$CROWD_HOST" "$@"; }
victim()  { ssh -i "$VICTIM_KEY" -o ConnectTimeout=10 "$VICTIM_HOST" "$@"; }

log() { echo "[$(date +%H:%M:%S)] $*"; }

# Draws a fresh value in [min, max] every call, so the campaign that runs
# this script a second time, or a different campaign entirely, does not
# repeat the same rate, duration, or burst shape for a given scenario.
# No two sessions or campaigns should share a traffic fingerprint.
rand_range() { local min="$1" max="$2"; echo $(( min + RANDOM % (max - min + 1) )); }

# Jitter a nominal value by +/-pct, for a sweep point that should stay near
# its intended center (a deliberate pps or num_sources progression) but
# still differ from the last time this exact sweep point ran.
jitter() { local v="$1" pct="${2:-10}"; local d=$(( v * pct / 100 )); [[ "$d" -lt 1 ]] && d=1; echo $(( v - d + RANDOM % (2 * d + 1) )); }

push_scripts() {
    log "pushing generator scripts to attacker and crowd hosts"
    scp -i "$ATTACKER_KEY" "$TRAFFIC_GEN_DIR"/attacker/attack_mp \
        "$TRAFFIC_GEN_DIR"/scenarios/{low_and_slow,pulse_flood,proto_shift,port_fixed_flood,fingerprint_chaos,concentrated_flood} \
        "$ATTACKER_HOST:/usr/local/bin/"
    attacker 'chmod +x /usr/local/bin/attack_mp /usr/local/bin/low_and_slow /usr/local/bin/pulse_flood /usr/local/bin/proto_shift /usr/local/bin/port_fixed_flood /usr/local/bin/fingerprint_chaos /usr/local/bin/concentrated_flood'
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/nat_crowd "$TRAFFIC_GEN_DIR"/scenarios/nat_crowd_dense "$TRAFFIC_GEN_DIR"/scenarios/normal_mix "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/nat_crowd /usr/local/bin/nat_crowd_dense /usr/local/bin/normal_mix'
}

setup_fixtures() {
    log "writing targets/source files on attacker and crowd hosts"
    # ~200 address pool, split by what each class needs: DDoS gets the most
    # because a forged source costs nothing (no interface, no cost per
    # address). Flash Crowd and Normal need real, locally-bound addresses
    # (curl --interface has to complete a genuine handshake), so they get
    # a real but smaller pool each: 50 and 30, on ranges that don't collide
    # with any real host on this subnet (.3 gateway, .104 attacker, .250
    # crowd itself).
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
        echo "crowd aliases: $(wc -l < /tmp/fc_source_ips.txt) Flash Crowd, $(wc -l < /tmp/normal_source_ips.txt) Normal"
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
        for i in $(seq 120 199); do ip addr del "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true; done
    '
    victim "pkill -f 'nc -l' 2>/dev/null" || true
}

start_stage1() {
    local label="$1"
    gw "pkill -x ddos_stage1 2>/dev/null; sleep 1
        rm -f /var/lib/ddos_stage1/baselines.json
        nohup /usr/local/bin/ddos_stage1 --interface '${GW_INGRESS_IFACE}' --egress-interface '${GW_EGRESS_IFACE}' \
            --victim-ips '${VICTIM_IP}' --label ${label} --train-csv '${REMOTE_TRAIN_CSV}' \
            --capture-mode kernel ${STAGE1_TUNING} > /root/campaign_session.log 2>&1 &"
    sleep 2
}

stop_stage1() { gw "pkill -x ddos_stage1 2>/dev/null" || true; sleep 2; }
set_label()   { gw "echo $1 | tee /run/ddos_stage1/train_label"; }
wait_warmup() { log "warming up (${WARMUP_S:-260}s)..."; sleep "${WARMUP_S:-260}"; }

session_normal() {
    local n="$1" profile="$2"
    log "=== Normal session $n (profile=$profile) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 400 $profile >/root/normal_session.log 2>&1 &"
    wait_warmup
    log "capturing normal traffic (120s)..."
    sleep 120
    crowd 'pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    stop_stage1
}

session_flash_crowd() {
    local n="$1" script="$2" rate="$3"
    log "=== Flash Crowd session $n ($script, rate=$rate) ==="
    start_stage1 0
    wait_warmup
    crowd "nohup /usr/local/bin/$script /tmp/targets.txt /tmp/fc_source_ips.txt 150 $rate >/root/crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    sleep 90
    set_label 0
    crowd "pkill -9 -f $script 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null" || true
    sleep 20
    stop_stage1
    sleep 20
}

session_ddos() {
    local n="$1" script="$2" args="$3"
    log "=== DDoS session $n ($script) ==="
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

session_normal 1 1; sleep 15   # sparse
session_normal 2 2; sleep 15   # moderate
session_normal 3 3; sleep 15   # bursty_legit
session_normal 4 4; sleep 15   # steady_low
session_normal 5 2; sleep 15   # moderate, repeat
session_normal 6 3; sleep 15   # bursty_legit, repeat

session_flash_crowd 1 nat_crowd "$(rand_range 10 20)"
session_flash_crowd 2 nat_crowd_dense "$(rand_range 20 30)"
session_flash_crowd 3 nat_crowd "$(rand_range 10 20)"
session_flash_crowd 4 nat_crowd_dense "$(rand_range 20 30)"
session_flash_crowd 5 nat_crowd "$(rand_range 10 20)"
session_flash_crowd 6 nat_crowd "$(rand_range 10 20)"

session_ddos 1 attack_mp "$(rand_range 75 105)"
session_ddos 2 low_and_slow "$(rand_range 75 105) $(rand_range 15 25)"
session_ddos 3 pulse_flood "$(rand_range 75 105) $(rand_range 6 10) $(rand_range 15 25)"
session_ddos 4 proto_shift "$(rand_range 75 105) $(rand_range 22 38)"
session_ddos 5 port_fixed_flood "$(rand_range 75 105) $(rand_range 60 100)"
session_ddos 6 fingerprint_chaos "$(rand_range 75 105) $(rand_range 30 50)"

# Structural-signal repeats: more TTL variance representation
# (low_and_slow, port_fixed_flood), more fingerprint diversity
# representation (fingerprint_chaos), and concentrated_flood, the one
# scenario where low entropy itself is the signal rather than something
# every other scenario deliberately defeats by spoofing broadly.
session_ddos 7 low_and_slow "$(jitter 90) $(jitter 20)"
session_ddos 8 low_and_slow "$(jitter 90) $(jitter 15)"
session_ddos 9 low_and_slow "$(jitter 90) $(jitter 25)"
session_ddos 10 port_fixed_flood "$(jitter 90) $(jitter 80)"
session_ddos 11 port_fixed_flood "$(jitter 90) $(jitter 60)"
session_ddos 12 port_fixed_flood "$(jitter 90) $(jitter 100)"
session_ddos 13 fingerprint_chaos "$(jitter 90) $(jitter 40)"
session_ddos 14 fingerprint_chaos "$(jitter 90) $(jitter 30)"
session_ddos 15 fingerprint_chaos "$(jitter 90) $(jitter 50)"
session_ddos 16 concentrated_flood "$(jitter 90) 1"
session_ddos 17 concentrated_flood "$(jitter 90) 2"
session_ddos 18 concentrated_flood "$(jitter 90) 3"

log "=== campaign complete, tearing down fixtures and restoring production stage1 ==="
teardown_fixtures
stop_stage1
gw 'systemctl start ddos-stage1'
gw "wc -l '${REMOTE_TRAIN_CSV}'"
scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "copied to $CSV_OUT"
log "DONE"
