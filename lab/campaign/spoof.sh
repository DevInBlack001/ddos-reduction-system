# Randomised source spoofing sessions, label 2. Sourced by run_spoof_campaign.sh
# after common.sh; relies on its helpers and on lab.conf's variables.
#
# The live benchmark showed a flood with a forged source per packet drawing no
# DDoS verdicts: it raises address entropy, so it reads as a crowd. These
# sessions add that traffic with its true label. Fixed sessions use one TTL and
# one window for every worker, varied sessions give each worker its own, and the
# worker count changes between sessions so the rate is not a constant. Normal
# traffic runs from the start, so warm-up learns a calm baseline and the flood
# arrives on top of it.

push_spoof_scripts() {
    log "pushing the spoof generator to the attacker host"
    scp -i "$ATTACKER_KEY" "$SCRIPT_DIR/campaign/attack_rand_spoof" "$SCRIPT_DIR/campaign/attack_raw_spoof" "$ATTACKER_HOST:/usr/local/bin/"
    attacker 'chmod +x /usr/local/bin/attack_rand_spoof /usr/local/bin/attack_raw_spoof'
}

session_spoof() {
    local n="$1" mode="$2" workers="$3"
    campaign_gate spoof "$n" || return 0
    log "=== Spoof session $n (mode $mode, $workers workers per target) ==="
    start_stage1 0
    crowd "nohup /usr/local/bin/normal_mix /tmp/targets.txt /tmp/normal_source_ips.txt 1200 $(( (n - 1) % 4 + 1 )) >/root/normal_session.log 2>&1 &"
    wait_warmup
    attacker "nohup /usr/local/bin/attack_rand_spoof /tmp/targets.txt 150 $mode $workers >/root/attack_session.log 2>&1 &"
    sleep 25
    set_label 2
    sleep 100
    set_label 0
    attacker 'pkill -9 -f "[a]ttack_raw_spoof" 2>/dev/null; killall -9 attack_rand_spoof hping3 2>/dev/null; sleep 1; killall -9 hping3 2>/dev/null; ! pidof hping3 >/dev/null' || log "hping3 still running on the attacker"
    sleep 20
    crowd 'pkill -9 -f normal_mix 2>/dev/null; pkill -9 curl 2>/dev/null; pkill -9 nc 2>/dev/null; sleep 1; pkill -9 curl 2>/dev/null' || true
    stop_stage1
    sleep 20
    campaign_session_done spoof "$n"
}

run_spoof_sessions() {
    local modes="${SPOOF_MODES:-fixed varied mixed}"
    case " $modes " in *" fixed "*)
        for n in $(seq 1 6); do
            session_spoof "$n" fixed "$(rand_range 1 3)"
        done ;;
    esac
    case " $modes " in *" varied "*)
        for n in $(seq 1 6); do
            session_spoof "$((n + 6))" varied "$(rand_range 1 3)"
        done ;;
    esac
    case " $modes " in *" mixed "*)
        for n in $(seq 1 6); do
            session_spoof "$((n + 12))" mixed "$(rand_range 1 3)"
        done ;;
    esac
}
