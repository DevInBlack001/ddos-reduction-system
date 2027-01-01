# Connection and flow state sessions. Sourced by run_flow_state_campaign.sh
# after common.sh; relies on its helpers and on lab.conf's variables.
#
# Four scenarios, each its own sessions with a fresh Stage 1 and baseline:
# distributed connection hold, low rate UDP pseudo flows and a low rate SYN
# trickle (all label 2), and long lived keep alive clients (label 0). Every
# generator runs on the crowd host, which owns the real alias source
# addresses. Normal traffic runs from the start so warm-up learns a calm
# baseline and the scenario arrives on top of it. The ramp before the label and
# the tail after it are written under label 255, which the sensor does not record.

FLOW_SCENARIOS="${FLOW_SCENARIOS:-flow_hold udp_pseudo_flows syn_trickle keepalive_clients}"
FLOW_SESSIONS="${FLOW_SESSIONS:-3}"
FLOW_SESSION_SECS="${FLOW_SESSION_SECS:-240}"

push_flow_state_scripts() {
    log "pushing the flow state generators to the crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/{flow_hold,udp_pseudo_flows,syn_trickle,keepalive_clients} "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/flow_hold /usr/local/bin/udp_pseudo_flows /usr/local/bin/syn_trickle /usr/local/bin/keepalive_clients'
}

flow_scenario_command() {
    case "$1" in
        flow_hold)         echo "/usr/local/bin/flow_hold /tmp/targets.txt /tmp/fc_source_ips.txt $2 $(rand_range 150 250)" ;;
        udp_pseudo_flows)  echo "/usr/local/bin/udp_pseudo_flows /tmp/targets.txt /tmp/fc_source_ips.txt $2 $(rand_range 30 90)" ;;
        syn_trickle)       echo "/usr/local/bin/syn_trickle /tmp/targets.txt /tmp/fc_source_ips.txt $2 $(rand_range 20 60)" ;;
        keepalive_clients) echo "/usr/local/bin/keepalive_clients /tmp/targets.txt /tmp/normal_source_ips.txt $2 30" ;;
    esac
}

session_flow_state() {
    local n="$1" scenario="$2" label="$3"
    campaign_gate flow_state "$n" || return 0
    log "=== Flow state session $n ($scenario, label $label) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $(( (n - 1) % 4 + 1 )) >/root/normal_session.log 2>&1 &"
    wait_warmup
    set_label 255
    local cmd
    cmd="$(flow_scenario_command "$scenario" "$FLOW_SESSION_SECS")"
    crowd "nohup $cmd >/root/flow_scenario.log 2>&1 &"
    sleep 30
    set_label "$label"
    sleep $(( FLOW_SESSION_SECS - 60 ))
    set_label 255
    sleep 30
    crowd "pkill -9 -f '[f]low_hold' 2>/dev/null; pkill -9 -f '[u]dp_pseudo_flows' 2>/dev/null; pkill -9 -f '[s]yn_trickle' 2>/dev/null; pkill -9 -f '[k]eepalive_clients' 2>/dev/null; pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; true"
    stop_stage1
    sleep 20
    campaign_session_done flow_state "$n"
}

run_flow_state_sessions() {
    local n=0 scenario label
    for scenario in $FLOW_SCENARIOS; do
        label=2
        [[ "$scenario" == keepalive_clients ]] && label=0
        for _ in $(seq 1 "$FLOW_SESSIONS"); do
            n=$((n + 1))
            session_flow_state "$n" "$scenario" "$label"
        done
    done
}
