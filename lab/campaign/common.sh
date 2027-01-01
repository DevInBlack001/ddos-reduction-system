# Shared helpers for the campaign session scripts (normal.sh,
# flash_crowd.sh, ddos.sh): SSH wrappers, fixture setup/teardown, Stage 1
# control, and the randomization helpers every session uses so no two
# runs produce the same traffic fingerprint. Sourced by run_campaign.sh
# after lab.conf, never run on its own.

# Only one campaign may drive the lab at a time: two at once restart each
# other's sensor and overwrite each other's labels.
exec 9>"${CAMPAIGN_LOCK:-/tmp/flod_campaign.lock}"
if ! flock -n 9; then
    echo "another campaign is already running, not starting" >&2
    exit 1
fi

gw()       { ssh -i "$GW_KEY" -o ConnectTimeout=10 "$GW_HOST" "$@"; }
attacker() { ssh -i "$ATTACKER_KEY" -o ConnectTimeout=10 "$ATTACKER_HOST" "$@"; }
crowd()    { ssh -i "$CROWD_KEY" -o ConnectTimeout=10 "$CROWD_HOST" "$@"; }
victim()   { ssh -i "$VICTIM_KEY" -o ConnectTimeout=10 "$VICTIM_HOST" "$@"; }

log() { echo "[$(date +%H:%M:%S)] $*"; }

# shellcheck source=/dev/null
source "$(dirname "${BASH_SOURCE[0]}")/progress.sh"

# Called at the start of a session. Returns 1 when the session is already
# recorded done on a resume (the caller returns). Exits the campaign cleanly
# when a pause was requested; a running session is never interrupted.
campaign_gate() {
    local label="$1" n="$2"
    if [[ "${CAMPAIGN_RESUME:-0}" == "1" ]] && campaign_session_finished "$label" "$n"; then
        log "skipping $label $n (already done)"
        return 1
    fi
    if campaign_pause_requested; then
        campaign_pause_exit "$label" "$n"
    fi
    return 0
}

campaign_pause_exit() {
    local label="$1" n="$2"
    log "pausing: restoring the normal service state"
    stop_stage1
    teardown_fixtures
    gw 'systemctl start ddos-stage1' || true
    scp -i "$GW_KEY" "$GW_HOST:${REMOTE_TRAIN_CSV}" "$CSV_OUT" && log "partial data copied to $CSV_OUT"
    log "paused before $label $n"
    exit 0
}

# Draws a fresh value in [min, max] every call, so the campaign that runs
# this script a second time, or a different campaign entirely, does not
# repeat the same rate, duration, or burst shape for a given scenario.
rand_range() { local min="$1" max="$2"; echo $(( min + RANDOM % (max - min + 1) )); }

# Jitter a nominal value by +/-pct, for a sweep point that should stay near
# its intended center (a deliberate pps or num_sources progression) but
# still differ from the last time this exact sweep point ran.
jitter() { local v="$1" pct="${2:-10}"; local d=$(( v * pct / 100 )); [[ "$d" -lt 1 ]] && d=1; echo $(( v - d + RANDOM % (2 * d + 1) )); }

# STRUCTURE_FOCUS=1 (the default): campaign runs 1-3 of this round keep
# each scenario's own rate argument inside a narrow band around one
# representative point (jitter, not rand_range's full sweep), so the
# sessions vary source spread, TTL, fingerprint, and protocol mix
# without rate moving nearly as much, confirming those features carry
# real signal on their own before rate variety is reintroduced. A
# literal fixed constant was tried first and rejected: every repeat of
# the same scenario then produced identical rate traffic, trading the
# rate-as-shortcut problem for a duplicate-session problem. Run 4 sets
# STRUCTURE_FOCUS=0 to bring the full sweep back, checking the
# structural signal survives once rate varies widely again too.
STRUCTURE_FOCUS="${STRUCTURE_FOCUS:-1}"
rate_arg() {
    local center="$1" lo="$2" hi="$3"
    if [[ "$STRUCTURE_FOCUS" == "1" ]]; then jitter "$center" 12; else rand_range "$lo" "$hi"; fi
}

push_scripts() {
    log "pushing generator scripts to attacker and crowd hosts"
    scp -i "$ATTACKER_KEY" "$TRAFFIC_GEN_DIR"/attacker/attack_mp \
        "$TRAFFIC_GEN_DIR"/scenarios/{low_and_slow,pulse_flood,proto_shift,port_fixed_flood,fingerprint_chaos,concentrated_flood,concentrated_low_rate,slowloris} \
        "$ATTACKER_HOST:/usr/local/bin/"
    attacker 'chmod +x /usr/local/bin/attack_mp /usr/local/bin/low_and_slow /usr/local/bin/pulse_flood /usr/local/bin/proto_shift /usr/local/bin/port_fixed_flood /usr/local/bin/fingerprint_chaos /usr/local/bin/concentrated_flood /usr/local/bin/concentrated_low_rate /usr/local/bin/slowloris'
    scp -i "$CROWD_KEY" "$TRAFFIC_GEN_DIR"/scenarios/{nat_crowd,nat_crowd_dense,normal_mix,wide_crowd_surge} "$CROWD_HOST:/usr/local/bin/"
    crowd 'chmod +x /usr/local/bin/nat_crowd /usr/local/bin/nat_crowd_dense /usr/local/bin/normal_mix /usr/local/bin/wide_crowd_surge'
    scp -i "$VICTIM_KEY" "$SCRIPT_DIR/campaign/http_response.sh" "$VICTIM_HOST:/root/http_response.sh"
    victim 'chmod +x /root/http_response.sh'
}

setup_fixtures() {
    # Production Stage 2 stays running independently of this script's own
    # start_stage1/stop_stage1 (which only ever touch the ad-hoc capture
    # binary), and it listens on the same IPC socket that ad-hoc binary
    # connects to. Found 2026-12-11, run 3: full rate sweep pushed Flash
    # Crowd's rate high enough that the deployed, not-yet-retrained
    # classifier scored it anomalous and the real ddos_blocklist/
    # ddos_ratelimit ipsets began dropping the crowd host's own traffic,
    # mid-run, with no error from anything this script watches (the
    # listener looked dead; it wasn't, the network path to it was cut).
    # Stop Stage 2 for the duration of the campaign and flush any
    # enforcement state left over from before this run started.
    gw "systemctl stop ddos-stage2 2>/dev/null || true"
    gw "ipset flush ddos_blocklist 2>/dev/null || true
        ipset flush ddos_ratelimit 2>/dev/null || true
        /opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py flush 2>/dev/null || true"
    # Stage 1's --train-csv always appends (by design: a single Stage 1
    # process accumulates across many window closes within one session,
    # and this script itself relies on that same append to accumulate
    # across the 54 session restarts of one run). Nothing before this
    # cleared the file between separate top-level runs of this script,
    # so a run launched today silently inherited every row a previous
    # run ever wrote, confirmed 2026-12-10: run 1's output spanned two
    # calendar days, half its rows stale from whatever ran before it.
    if [[ "${CAMPAIGN_RESUME:-0}" != "1" ]]; then
        gw "rm -f '${REMOTE_TRAIN_CSV}'"
    fi
    log "writing targets/source files on attacker and crowd hosts"
    # ~200 address pool, split by what each class needs: DDoS gets the most
    # because a forged source costs nothing (no interface, no cost per
    # address). Flash Crowd and Normal need real, locally-bound addresses
    # (curl --interface has to complete a full handshake), so they get
    # a real but smaller pool each: 50 and 30, on ranges that don't collide
    # with any real host on this subnet (.3 gateway, .104 attacker, .250
    # crowd itself).
    attacker "printf '%s\n' $(campaign_targets) > /tmp/targets.txt
              seq 1 254 | shuf | head -120 | awk '{print \"198.51.100.\"\$1}' > /tmp/source_ips.txt"

    crowd '
        IFACE=$(ip -4 route show default | awk "{print \$5; exit}")
        BASE_IP=$(ip -4 addr show "$IFACE" | awk "/inet /{print \$2; exit}" | cut -d/ -f1)
        PREFIX=$(echo "$BASE_IP" | cut -d. -f1-3)
        rm -f /tmp/fc_source_ips.txt /tmp/normal_source_ips.txt
        for i in $(seq 120 169); do
            ip addr add "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true
            echo "${PREFIX}.${i}" >> /tmp/fc_source_ips.txt
        done
        for i in $(seq 170 199); do
            ip addr add "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true
            echo "${PREFIX}.${i}" >> /tmp/normal_source_ips.txt
        done
        echo "crowd aliases: $(wc -l < /tmp/fc_source_ips.txt) Flash Crowd, $(wc -l < /tmp/normal_source_ips.txt) Normal"
    '
    crowd "printf '%s\n' $(campaign_targets) > /tmp/targets.txt"

    log "starting a plain HTTP listener on the victim host (port ${VICTIM_PORT})"
    # A shell loop respawning a one-shot `nc -l` used to serve this: found
    # 2026-12-10, twice, that it silently stopped respawning (busybox nc
    # printed its own "punt!" line and exited in a way that killed the
    # whole wrapping loop, not just that one iteration), with no error of
    # its own to catch. busybox nc's -lk (persistent, serves every
    # connection without exiting) plus -e (run a program per connection)
    # needs no wrapping loop at all, confirmed to survive repeated and
    # concurrent connections in testing that the old loop never did.
    victim "pkill -f '[n]c -lk -p ${VICTIM_PORT} ' 2>/dev/null; true"
    victim "nohup nc -lk -p ${VICTIM_PORT} -e /root/http_response.sh >/root/nc_http.log 2>&1 &"
}

teardown_fixtures() {
    crowd '
        IFACE=$(ip -4 route show default | awk "{print \$5; exit}")
        BASE_IP=$(ip -4 addr show "$IFACE" | awk "/inet /{print \$2; exit}" | cut -d/ -f1)
        PREFIX=$(echo "$BASE_IP" | cut -d. -f1-3)
        for i in $(seq 120 199); do ip addr del "${PREFIX}.${i}/32" dev "$IFACE" 2>/dev/null || true; done
    '
    victim "pkill -f '[n]c -lk -p ${VICTIM_PORT} ' 2>/dev/null" || true
    gw "systemctl start ddos-stage2 2>/dev/null || true"
}

# The destinations every generator targets: the first victim, then each address
# in VICTIM2_ADDRS (space separated, optional) on VICTIM2_PORT.
campaign_targets() {
    local out="'${VICTIM_IP}:${VICTIM_PORT}'" a
    for a in ${VICTIM2_ADDRS:-}; do
        out="$out '${a}:${VICTIM2_PORT:-8080}'"
    done
    echo "$out"
}

# The comma separated address list the sensor protects during a capture.
campaign_victim_ips() {
    local out="${VICTIM_IP}" a
    for a in ${VICTIM2_ADDRS:-}; do
        out="$out,$a"
    done
    echo "$out"
}

SESSION_ROWS0=""

# Rows in the gateway CSV, the first of the new session's rows being the next one.
csv_rows() { gw "wc -l < '${REMOTE_TRAIN_CSV}' 2>/dev/null || echo 0" 2>/dev/null | tail -n 1; }

# Logs how many rows the session wrote and how many carried traffic, and warns
# when there are few rows or none with traffic.
report_session_rows() {
    [[ -n "$SESSION_ROWS0" ]] || return 0
    local now added active
    now=$(csv_rows)
    [[ "$now" =~ ^[0-9]+$ && "$SESSION_ROWS0" =~ ^[0-9]+$ ]] || { SESSION_ROWS0=""; return 0; }
    added=$(( now - SESSION_ROWS0 ))
    active=$(gw "awk -F, -v s=$(( SESSION_ROWS0 + 1 )) 'NR==1{for(i=1;i<=NF;i++) if(\$i==\"ewma_rate\") c=i} NR>=s && c && \$c>=0.5{a++} END{print a+0}' '${REMOTE_TRAIN_CSV}'" 2>/dev/null | tail -n 1)
    log "session wrote ${added} rows, ${active:-?} with traffic"
    if (( added < 100 )); then
        log "WARNING: session wrote only ${added} rows"
    elif [[ "${active:-}" == 0 ]]; then
        log "WARNING: session wrote ${added} rows and none carried traffic"
    fi
    SESSION_ROWS0=""
}

start_stage1() {
    local label="$1"
    SESSION_ROWS0=$(csv_rows)
    gw "pkill -x ddos_stage1 2>/dev/null; sleep 1
        rm -f /var/lib/ddos_stage1/baselines.json
        nohup /usr/local/bin/ddos_stage1 --interface '${GW_INGRESS_IFACE}' --egress-interface '${GW_EGRESS_IFACE}' \
            --victim-ips '$(campaign_victim_ips)' --label ${label} --train-csv '${REMOTE_TRAIN_CSV}' \
            --capture-mode ${CAPTURE_MODE:-kernel} ${STAGE1_TUNING} > /root/campaign_session.log 2>&1 &"
    sleep 2
}

stop_stage1() { gw "pkill -x ddos_stage1 2>/dev/null" || true; sleep 2; report_session_rows; }
set_label()   { gw "echo $1 | tee /run/ddos_stage1/train_label"; }
# Seconds since any target last logged a warm-up window (999 when none has).
warmup_quiet_s() {
    gw "l=\$(grep -a 'warm-up window' /root/campaign_session.log | tail -n 1 | sed -E 's/^\\[([0-9T:.-]+)Z.*/\\1/')
        if [ -z \"\$l\" ]; then echo 999; else echo \$(( \$(date +%s) - \$(date -d \"\$l\" +%s) )); fi" 2>/dev/null | tail -n 1
}

# Waits WARMUP_S at least, then until no target is still warming up. A target
# with little traffic needs up to 400 windows, so a fixed wait can end early and
# the labelled traffic would land before any row is written.
wait_warmup() {
    local max="${WARMUP_MAX_S:-700}" waited="${WARMUP_S:-260}" quiet
    log "warming up (at least ${waited}s, until every target is warm)..."
    sleep "$waited"
    while (( waited < max )); do
        quiet=$(warmup_quiet_s)
        # An idle lab logs no warm-up windows, yet still needs its 400 windows.
        if [[ "$quiet" == 999 ]] && (( waited < ${WARMUP_IDLE_S:-430} )); then
            sleep 10
            waited=$(( waited + 10 ))
            continue
        fi
        if [[ "$quiet" =~ ^[0-9]+$ ]] && (( quiet >= 8 )); then
            log "warm-up finished after ${waited}s"
            return 0
        fi
        sleep 10
        waited=$(( waited + 10 ))
    done
    log "warm-up still running after ${max}s, continuing"
}
