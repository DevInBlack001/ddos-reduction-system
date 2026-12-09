# Flash Crowd-label sessions. Sourced by run_campaign.sh after common.sh;
# relies on its helpers and on lab.conf's variables already being set.
#
# nat_crowd_dense sessions are built to sit in the same rate/entropy/
# dominance range as the DDoS sessions, so only the structural signals
# (fingerprint diversity, source port entropy) still tell them apart.
# Two of every three sessions use plain nat_crowd (the more common shape
# in practice), one in three uses nat_crowd_dense; both pick their NAT
# addresses randomly from the pool each run (see traffic-gen/scenarios),
# so repeating a script still varies which addresses carry the crowd. 18
# sessions matches the DDoS session count: the model needs to learn the
# nature of a flash crowd, not memorize a handful of fixed examples.

session_flash_crowd() {
    local n="$1" script="$2" rate="$3"
    log "=== Flash Crowd session $n ($script, rate=$rate) ==="
    start_stage1 0
    wait_warmup
    crowd "nohup /usr/local/bin/$script /tmp/targets.txt /tmp/fc_source_ips.txt 150 $rate >/root/crowd_session.log 2>&1 &"
    sleep 25
    set_label 1
    sleep 90
    set_label 0
    crowd "pkill -9 -f $script 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null" || true
    sleep 20
    stop_stage1
    sleep 20
}

run_flash_crowd_sessions() {
    for n in $(seq 1 18); do
        if (( n % 3 == 0 )); then
            session_flash_crowd "$n" nat_crowd_dense "$(rand_range 20 30)"
        else
            session_flash_crowd "$n" nat_crowd "$(rand_range 10 20)"
        fi
    done
}
