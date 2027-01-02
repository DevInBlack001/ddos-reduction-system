# TTL diverse Normal and Flash Crowd sessions. Sourced by run_ttl_campaign.sh
# after common.sh; relies on its helpers and on lab.conf's variables.
#
# The training set's windows with non-zero TTL variance are mostly DDoS, so a
# crowd or a Normal population with a different hop distance per client looked
# like an attack (docs/known-gaps.md). These sessions add that traffic with
# its true label. Every source keeps one TTL for the whole session.

push_ttl_scripts() {
    log "pushing TTL generators to the crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/{ttl_normal,ttl_crowd} "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/ttl_normal /usr/local/bin/ttl_crowd'
}

session_ttl_normal() {
    local n="$1" users="$2"
    campaign_gate ttl_normal "$n" || return 0
    log "=== TTL Normal session $n (users=$users) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/ttl_normal /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $users >/root/ttl_normal_session.log 2>&1 &"
    wait_warmup
    log "capturing TTL diverse normal traffic (120s)..."
    sleep 120
    crowd 'pkill -9 -f ttl_normal 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    stop_stage1
    campaign_session_done ttl_normal "$n"
}

session_ttl_crowd() {
    local n="$1" delay_low="$2" delay_high="$3"
    campaign_gate ttl_crowd "$n" || return 0
    log "=== TTL Flash Crowd session $n (delay ${delay_low}s to ${delay_high}s) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/ttl_normal /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $(jitter 40 30) >/root/ttl_normal_session.log 2>&1 &"
    wait_warmup
    crowd "nohup /usr/local/bin/ttl_crowd /tmp/targets.txt /tmp/fc_source_ips.txt 150 $delay_low $delay_high >/root/ttl_crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    sleep 90
    set_label 0
    crowd 'pkill -9 -f ttl_crowd 2>/dev/null; pkill -9 -f ttl_normal 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    sleep 20
    stop_stage1
    sleep 20
    campaign_session_done ttl_crowd "$n"
}

run_ttl_sessions() {
    for n in $(seq 1 6); do
        session_ttl_normal "$n" "$(jitter 100 30)"
        sleep 15
    done
    for n in $(seq 1 6); do
        local low high
        low="0.$(rand_range 1 4)"
        high="$(rand_range 1 2).$(rand_range 0 9)"
        session_ttl_crowd "$n" "$low" "$high"
    done
}
