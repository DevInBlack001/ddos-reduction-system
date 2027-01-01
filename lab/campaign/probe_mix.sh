# Normal sessions that gain a handful of extra legitimate clients. Sourced by
# run_probe_mix_campaign.sh after common.sh; relies on its helpers and on
# lab.conf's variables.
#
# A few extra clients arriving over a calm baseline lift the rate to two to four
# times the baseline with no concentration. The service preservation validation
# showed the RandomForest calling 35 to 50 percent of such windows DDoS, which
# rate limits the clients. Normal only windows keep label 0 and the windows with
# the extra clients get label 1.

push_probe_mix_scripts() {
    log "pushing the probe client and TTL generators to the crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/ttl_normal "$CROWD_HOST:/usr/local/bin/"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR/../scripts/probe_clients.py" "$CROWD_HOST:/root/probe_clients.py"
    crowd 'chmod +x /usr/local/bin/ttl_normal'
}

session_probe_mix() {
    local n="$1" users="$2" rate="$3"
    campaign_gate probe_mix "$n" || return 0
    log "=== probe mix session $n (users=$users, probe rate $rate per second) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/ttl_normal /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $users >/root/ttl_normal_session.log 2>&1 &"
    wait_warmup
    log "capturing Normal only (60s)..."
    sleep 60
    crowd "nohup python3 /root/probe_clients.py /tmp/targets.txt /tmp/fc_source_ips.txt 150 $rate >/root/probe_mix_session.csv 2>/dev/null &"
    sleep 20
    set_label 1
    log "capturing Normal plus the extra clients (100s)..."
    sleep 100
    set_label 0
    crowd 'pkill -9 -f probe_clients 2>/dev/null; pkill -9 -f ttl_normal 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    sleep 20
    stop_stage1
    sleep 15
    campaign_session_done probe_mix "$n"
}

run_probe_mix_sessions() {
    for n in $(seq 1 "${PROBE_MIX_SESSIONS:-8}"); do
        session_probe_mix "$n" "$(jitter 25 30)" "$(rand_range 6 18)"
    done
}
