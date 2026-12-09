# DDoS-label sessions. Sourced by run_campaign.sh after common.sh;
# relies on its helpers and on lab.conf's variables already being set.
#
# Deliberately varies every feature the classifier reads, not just rate
# and protocol: source spread, TTL, source port, TCP window/fingerprint,
# and burst shape all move across these sessions. Sessions 7-18 repeat the
# structural-signal scenarios so a feature other than rate gets real
# separating power: concentrated_flood for entropy (every other scenario
# here deliberately raises entropy by spoofing broadly), low_and_slow and
# port_fixed_flood for TTL variance, fingerprint_chaos for fingerprint
# diversity.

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

run_ddos_sessions() {
    session_ddos 1 attack_mp "$(rand_range 75 105)"
    session_ddos 2 low_and_slow "$(rand_range 75 105) $(rand_range 15 25)"
    session_ddos 3 pulse_flood "$(rand_range 75 105) $(rand_range 6 10) $(rand_range 15 25)"
    session_ddos 4 proto_shift "$(rand_range 75 105) $(rand_range 22 38)"
    session_ddos 5 port_fixed_flood "$(rand_range 75 105) $(rand_range 60 100)"
    session_ddos 6 fingerprint_chaos "$(rand_range 75 105) $(rand_range 30 50)"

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
}
