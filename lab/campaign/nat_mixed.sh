# Normal sessions that gain a NAT dense Flash Crowd. Sourced by
# run_nat_mixed_campaign.sh after common.sh; relies on its helpers and on
# lab.conf's variables.
#
# A crowd behind two shared addresses lifts both the rate and the dominance of
# the busiest source. The service preservation validation showed the
# RandomForest calling about a quarter of such windows DDoS, with hard blocks
# on legitimate addresses. The training set holds this crowd on its own but
# few windows of it on top of a Normal baseline. Normal only windows keep
# label 0 and the windows with the crowd running get label 1.

push_nat_mixed_scripts() {
    log "pushing the NAT crowd and TTL generators to the crowd host"
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/{ttl_normal,nat_crowd_dense} "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/ttl_normal /usr/local/bin/nat_crowd_dense'
}

session_nat_mixed() {
    local n="$1" users="$2" clients="$3"
    campaign_gate nat_mixed "$n" || return 0
    log "=== NAT mixed session $n (users=$users, clients per address $clients) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/ttl_normal /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $users >/root/ttl_normal_session.log 2>&1 &"
    wait_warmup
    log "capturing Normal only (60s)..."
    sleep 60
    crowd "nohup /usr/local/bin/nat_crowd_dense /tmp/targets.txt /tmp/fc_source_ips.txt 150 $clients >/root/nat_crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    log "capturing Normal plus the NAT crowd (100s)..."
    sleep 100
    set_label 0
    crowd 'pkill -9 -f nat_crowd_dense 2>/dev/null; pkill -9 -f ttl_normal 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    sleep 20
    stop_stage1
    sleep 15
    campaign_session_done nat_mixed "$n"
}

run_nat_mixed_sessions() {
    for n in $(seq 1 "${NAT_MIXED_SESSIONS:-6}"); do
        session_nat_mixed "$n" "$(jitter 40 40)" "$(rand_range 8 30)"
    done
}
