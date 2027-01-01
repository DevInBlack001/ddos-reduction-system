# Protocol example sessions. Sourced by run_protocol_campaign.sh after
# common.sh; relies on its helpers and on lab.conf's variables.
#
# Each protocol (ICMP, UDP, SCTP, GRE, ESP) runs in three shapes, each its own
# session with a fresh Stage 1 and baseline: a quiet Normal example (label 0),
# a surge from many sources (label 1) and a steady high rate flood (label 2).
# Every generator runs on the crowd host, which owns the real alias source
# addresses. The ordinary Normal mix runs from the start so warm-up learns a
# calm baseline and the example arrives on top of it. The ramp before the label
# and the tail after it are written under label 255, which the sensor does not
# record, so label 0 rows are only ever the calm Normal traffic.

PROTO_LIST="${PROTO_LIST:-icmp udp sctp gre esp}"
PROTO_SHAPES="${PROTO_SHAPES:-normal crowd attack}"
PROTO_SESSIONS="${PROTO_SESSIONS:-1}"
PROTO_SESSION_SECS="${PROTO_SESSION_SECS:-240}"

push_protocol_scripts() {
    log "pushing the protocol generator to the crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/proto_traffic "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/proto_traffic'
}

protocol_shape_label() {
    case "$1" in
        normal) echo 0 ;;
        crowd)  echo 1 ;;
        attack) echo 2 ;;
    esac
}

session_protocol() {
    local n="$1" proto="$2" shape="$3" label
    label="$(protocol_shape_label "$shape")"
    campaign_gate protocols "$n" || return 0
    log "=== Protocol session $n ($proto, $shape, label $label) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $(( (n - 1) % 4 + 1 )) >/root/normal_session.log 2>&1 &"
    wait_warmup
    set_label 255
    crowd "nohup python3 /usr/local/bin/proto_traffic $proto $shape /tmp/targets.txt /tmp/fc_source_ips.txt $PROTO_SESSION_SECS >/root/proto_scenario.log 2>&1 &"
    sleep 30
    set_label "$label"
    sleep $(( PROTO_SESSION_SECS - 60 ))
    set_label 255
    sleep 30
    crowd "pkill -9 -f '[p]roto_traffic' 2>/dev/null; pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; true"
    stop_stage1
    sleep 20
    campaign_session_done protocols "$n"
}

run_protocol_sessions() {
    local n=0 proto shape
    for proto in $PROTO_LIST; do
        for shape in $PROTO_SHAPES; do
            for _ in $(seq 1 "$PROTO_SESSIONS"); do
                n=$((n + 1))
                session_protocol "$n" "$proto" "$shape"
            done
        done
    done
}
