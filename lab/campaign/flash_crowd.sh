# Flash Crowd-label sessions. Sourced by run_campaign.sh after common.sh;
# relies on its helpers and on lab.conf's variables already being set.
#
# nat_crowd_dense sessions are built to sit in the same rate/entropy/
# dominance range as the DDoS sessions, so only the structural signals
# (fingerprint diversity, source port entropy) still tell them apart.
# Most sessions use plain nat_crowd (the more common shape in practice);
# both pick their NAT addresses randomly from the pool each run (see
# traffic-gen/scenarios), so repeating a script still varies which
# addresses carry the crowd. 18 sessions matches the DDoS session count:
# the model needs to learn the nature of a flash crowd, not memorize a
# handful of fixed examples.
#
# wide_crowd_surge sessions are the deliberate counterpart to
# concentrated_low_rate on the DDoS side (see ddos.sh): nat_crowd_dense
# already pushes rate up by narrowing to 2 NAT addresses, pairing
# high-rate with low-entropy/high-dominance the same way every DDoS
# scenario used to. wide_crowd_surge pushes rate up the same way while
# spreading across most or all of the real address pool, so rate climbs
# into DDoS territory without entropy/dominance following it, breaking
# the correlation that let a classifier answer from rate alone
# (docs/training.md#permutation-importance-a-third-output).

session_flash_crowd() {
    local n="$1" script="$2" args="$3"
    campaign_gate flash_crowd "$n" || return 0
    log "=== Flash Crowd session $n ($script, args=$args) ==="
    start_stage1 0
    wait_warmup
    crowd "nohup /usr/local/bin/$script /tmp/targets.txt /tmp/fc_source_ips.txt 150 $args >/root/crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    sleep 90
    set_label 0
    crowd "pkill -9 -f $script 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null" || true
    sleep 20
    stop_stage1
    sleep 20
    campaign_session_done flash_crowd "$n"
}

run_flash_crowd_sessions() {
    for n in $(seq 1 18); do
        if (( n % 6 == 0 )); then
            session_flash_crowd "$n" wide_crowd_surge "$(rate_arg 25 20 30) 0"
        elif (( n % 3 == 0 )); then
            session_flash_crowd "$n" nat_crowd_dense "$(rate_arg 25 20 30)"
        else
            session_flash_crowd "$n" nat_crowd "$(rate_arg 15 10 20)"
        fi
    done
}
