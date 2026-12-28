# Normal-label sessions. Sourced by run_campaign.sh after common.sh;
# relies on its helpers and on lab.conf's variables already being set.
#
# normal_mix's own four profiles each jitter their client count and
# pacing +/-30% every invocation (see traffic-gen/scenarios/normal_mix),
# so cycling through the same profile repeatedly still produces 18
# genuinely different sessions, not 18 copies of four fixed shapes. 18
# sessions matches the DDoS session count, since the point is for the
# model to learn the nature of each class, not memorize however many
# examples one class happened to get.

session_normal() {
    local n="$1" profile="$2"
    campaign_gate normal "$n" || return 0
    log "=== Normal session $n (profile=$profile) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 400 $profile >/root/normal_session.log 2>&1 &"
    wait_warmup
    log "capturing normal traffic (120s)..."
    sleep 120
    crowd 'pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    stop_stage1
    campaign_session_done normal "$n"
}

run_normal_sessions() {
    for n in $(seq 1 18); do
        profile=$(( (n - 1) % 4 + 1 ))
        session_normal "$n" "$profile"
        sleep 15
    done
}
