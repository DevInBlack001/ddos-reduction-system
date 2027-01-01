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
#
# concentrated_low_rate sessions exist for a problem the above did not
# actually fix: concentrated_flood pairs low entropy with high rate every
# time, same as every other DDoS scenario here, so a classifier could
# tell DDoS from the rest using rate alone and never need entropy or
# dominance at all, confirmed via permutation importance on sessions
# withheld during training (docs/training.md#permutation-importance-a-
# third-output). concentrated_low_rate is the same low-entropy,
# high-dominance shape at a rate that overlaps Normal/Flash Crowd
# instead, so rate stops being a reliable shortcut.
#
# slowloris is a real Layer 7 slow-headers attack (fully
# handshaked TCP connections from this host's own one real address, no
# spoofing possible for this attack family), the lowest-entropy,
# highest-dominance shape in this set but via completely different
# packet mechanics than every hping3 scenario above, so the model does
# not just learn "no TCP options and a crafted window" as what low
# entropy looks like.

session_ddos() {
    local n="$1" script="$2" args="$3"
    campaign_gate ddos "$n" || return 0
    log "=== DDoS session $n ($script) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $(( (n - 1) % 4 + 1 )) >/root/normal_session.log 2>&1 &"
    wait_warmup
    attacker "nohup /usr/local/bin/$script /tmp/targets.txt /tmp/source_ips.txt $args >/root/attack_session.log 2>&1 &"
    sleep 25
    set_label 2
    sleep 120
    set_label 0
    attacker "pkill -9 -f $script 2>/dev/null; pkill -9 hping3 2>/dev/null; sleep 1; pkill -9 hping3 2>/dev/null" || true
    sleep 20
    crowd 'pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    stop_stage1
    sleep 20
    campaign_session_done ddos "$n"
}

run_ddos_sessions() {
    session_ddos 1 attack_mp "$(rand_range 75 105)"
    session_ddos 2 low_and_slow "$(rand_range 75 105) $(rate_arg 20 15 25)"
    if [[ "$STRUCTURE_FOCUS" == "1" ]]; then
        # pulse_flood's whole point is a rate burst against the EWMA
        # boundary, not a structural signal, so it has no fixed-rate
        # form worth running this round. concentrated_low_rate fills
        # the slot instead, same reasoning as sessions 17-18 below.
        session_ddos 3 concentrated_low_rate "$(rand_range 75 105) 1 $(rand_range 10 20)"
    else
        session_ddos 3 pulse_flood "$(rand_range 75 105) $(rand_range 6 10) $(rand_range 15 25)"
    fi
    session_ddos 4 proto_shift "$(rand_range 75 105) $(rand_range 22 38)"
    session_ddos 5 port_fixed_flood "$(rand_range 75 105) $(rate_arg 80 60 100)"
    session_ddos 6 fingerprint_chaos "$(rand_range 75 105) $(rate_arg 40 30 50)"

    session_ddos 7 slowloris "$(rand_range 60 180) $(rand_range 100 200)"
    session_ddos 8 low_and_slow "$(jitter 90) $(rate_arg 20 15 25)"
    session_ddos 9 low_and_slow "$(jitter 90) $(rate_arg 20 15 25)"
    session_ddos 10 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
    session_ddos 11 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
    session_ddos 12 port_fixed_flood "$(jitter 90) $(rate_arg 80 60 100)"
    session_ddos 13 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
    session_ddos 14 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
    session_ddos 15 fingerprint_chaos "$(jitter 90) $(rate_arg 40 30 50)"
    session_ddos 16 concentrated_flood "$(jitter 90) 1"
    session_ddos 17 concentrated_low_rate "$(jitter 90) 2 $(rate_arg 20 15 30)"
    session_ddos 18 concentrated_low_rate "$(jitter 90) 3 $(rate_arg 18 10 25)"
}
