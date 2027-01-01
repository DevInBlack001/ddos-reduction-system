# TTL diverse Normal sessions that gain a TTL diverse Flash Crowd. Sourced by
# run_ttl_mixed_campaign.sh after common.sh; relies on its helpers and on
# lab.conf's variables.
#
# The earlier TTL sessions run the crowd alone against an empty baseline, so
# the training set holds few TTL diverse crowd windows at two to five times a
# Normal baseline. A crowd on top of Normal traffic with varied hop distances
# was drawing DDoS verdicts from the RandomForest (docs/known-gaps.md). Normal
# only windows keep label 0 and the windows with both running get label 1.

push_ttl_mixed_scripts() {
    log "pushing TTL generators to the crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/{ttl_normal,ttl_crowd} "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/ttl_normal /usr/local/bin/ttl_crowd'
}

session_ttl_mixed() {
    local n="$1" users="$2" delay_low="$3" delay_high="$4"
    campaign_gate ttl_mixed "$n" || return 0
    log "=== TTL mixed session $n (users=$users, crowd delay ${delay_low}s to ${delay_high}s) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/ttl_normal /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $users >/root/ttl_normal_session.log 2>&1 &"
    wait_warmup
    log "capturing TTL diverse Normal only (60s)..."
    sleep 60
    crowd "nohup /usr/local/bin/ttl_crowd /tmp/targets.txt /tmp/fc_source_ips.txt 150 $delay_low $delay_high >/root/ttl_crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    log "capturing TTL diverse Normal plus Flash Crowd (90s)..."
    sleep 90
    set_label 0
    crowd 'pkill -9 -f ttl_crowd 2>/dev/null; pkill -9 -f ttl_normal 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    sleep 20
    stop_stage1
    sleep 15
    campaign_session_done ttl_mixed "$n"
}

run_ttl_mixed_sessions() {
    for n in $(seq 1 "${TTL_MIXED_SESSIONS:-8}"); do
        local low high
        low="0.$(rand_range 1 4)"
        high="$(rand_range 0 2).$(rand_range 5 9)"
        session_ttl_mixed "$n" "$(jitter 100 30)" "$low" "$high"
    done
}
