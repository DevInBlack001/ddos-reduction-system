# Mixed Normal and Flash Crowd sessions. Sourced by run_mixed_campaign.sh
# after common.sh; relies on its helpers and on lab.conf's variables.
#
# Each session runs ordinary Normal traffic through warm-up, so the baseline
# is a Normal one, then adds a Flash Crowd on top of it. Normal-only windows
# keep label 0 and the windows with both running get label 1. This is the
# traffic the benchmark's normal_flashcrowd phase sends, which the model
# otherwise sees only as separate Normal and Flash Crowd sessions.

session_mixed() {
    local n="$1" profile="$2" script="$3" args="$4"
    campaign_gate mixed "$n" || return 0
    log "=== Mixed session $n (normal_mix profile=$profile + $script, args=$args) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $profile >/root/normal_session.log 2>&1 &"
    wait_warmup
    log "capturing Normal only (60s)..."
    sleep 60
    crowd "nohup /usr/local/bin/$script /tmp/targets.txt /tmp/fc_source_ips.txt 150 $args >/root/crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    log "capturing Normal plus Flash Crowd (90s)..."
    sleep 90
    set_label 0
    crowd "pkill -9 -f $script 2>/dev/null; pkill -9 -f normal_mix 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null" || true
    sleep 20
    stop_stage1
    sleep 15
    campaign_session_done mixed "$n"
}

run_mixed_sessions() {
    for n in $(seq 1 8); do
        local profile=$(( (n - 1) % 4 + 1 ))
        if (( n % 4 == 0 )); then
            session_mixed "$n" "$profile" wide_crowd_surge "$(rate_arg 25 20 30) 0"
        elif (( n % 2 == 0 )); then
            session_mixed "$n" "$profile" nat_crowd_dense "$(rate_arg 25 20 30)"
        else
            session_mixed "$n" "$profile" nat_crowd "$(rate_arg 15 10 20)"
        fi
    done
}
