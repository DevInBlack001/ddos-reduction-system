#!/usr/bin/env bash
# =============================================================================
# benchmark_live.sh: the live-traffic counterpart to
# scripts/benchmark_fixed_threshold.py, run once per capture backend.
# =============================================================================
#
# That script replays an already-captured CSV offline; this one drives real
# traffic at a real, running deployment and reports what the deployed system
# actually did: detection counts, misclassifications, enforcement actions,
# and the resulting firewall state. Where the offline benchmark answers "does
# the trained model generalize," this answers "does the deployed pipeline,
# warm-up, hysteresis, block tiers and all, behave the way that implies."
#
# One session runs the full seven phase set for each capture backend in
# CAPTURE_MODES (default "kernel pcap"), so the two backends see the same
# phases and the same generators, and the analysis compares them. Between
# backends the script switches Stage 1's capture mode through
# /etc/ddos_stage1/tuning.env, times the downtime, and at the end restores the
# original configuration and times that rollback too. Each run starts from a
# clean enforcement state (every backend emptied, Stage 2 restarted), so blocks
# from an earlier run cannot change a later run's results. If the script is
# interrupted, an exit trap performs the same rollback.
#
# With LATENCY_PROBE_TARGET set it also measures packet latency through the
# gateway in every phase, and with LIMIT_STEPS_PPS set it ends each run with a
# ladder of rising packet rates that finds the gateway's throughput and
# bandwidth limits (see the example config).
#
# Per phase and per backend it records: traffic and throughput (packets and
# bits per second, from the capture counters and from the network interface),
# packets dropped at capture and by the firewall, CPU (per service and
# system wide, softirq included), context switches, memory, Stage 2 latency
# (window handoff, inference, enforcement, window close to rule applied),
# and the time from the start of an attack phase to the first detection and
# the first block.
#
# Traffic generation is deliberately not prescribed here either, matching
# docs/training.md's own stance: this script orchestrates phase timing,
# warm-up detection, log capture, and reporting, but the actual Normal /
# Flash Crowd / Attacker traffic comes from whatever start/stop commands you
# configure, run over SSH on your own generator hosts.
#
# Seven phases, each traffic type introduced alone first, then every pairwise
# combination, then all three together: Normal, Flash Crowd, Attacker,
# Normal+Flash Crowd, Normal+Attacker, Flash Crowd+Attacker, all three. Each
# phase only starts or stops the generators whose desired state actually
# changed from the previous phase, so a generator already running into a
# mixed phase keeps running without a restart.
#
# The gateway's Stage 1 sensor and Stage 2 service restart once per run, and
# enforcement is emptied each time. Do not run this while the gateway
# protects live traffic.
#
# Usage:
#   bash scripts/benchmark_live.sh <config-file>
#
# See scripts/benchmark_live.example.env for every variable this reads and
# what it means. Copy it, fill in your own hosts, targets, and generator
# commands, and pass the copy as the one argument.
# =============================================================================
set -uo pipefail

CONFIG="${1:-}"
if [ -z "$CONFIG" ] || [ ! -f "$CONFIG" ]; then
    echo "Usage: bash scripts/benchmark_live.sh <config-file>" >&2
    echo "See scripts/benchmark_live.example.env for the format." >&2
    exit 1
fi
# The config is sourced as shell, so it must belong to this account or root and
# must not be writable by everyone.
config_owner=$(stat -c %u "$CONFIG")
if [ "$config_owner" != "$(id -u)" ] && [ "$config_owner" != 0 ]; then
    echo "Config error: $CONFIG belongs to another account" >&2
    exit 1
fi
if [ $(( 8#$(stat -c %a "$CONFIG") & 8#002 )) -ne 0 ]; then
    echo "Config error: $CONFIG is writable by everyone" >&2
    exit 1
fi
# shellcheck source=/dev/null
source "$CONFIG"

: "${GATEWAY_HOST:?set in config}"
: "${GATEWAY_SSH_KEY:?set in config}"
: "${TARGET_IPS:?set in config, comma separated}"
: "${STAGE1_UNIT:=ddos-stage1.service}"
: "${STAGE2_UNIT:=ddos-stage2.service}"
: "${BLOCKLIST_SET:=ddos_blocklist}"
: "${RATELIMIT_SET:=ddos_ratelimit}"
: "${WARMUP_TIMEOUT_SECS:=900}"
: "${NORMAL_SECS:=120}"
: "${FLASHCROWD_SECS:=120}"
: "${ATTACK_SECS:=180}"
: "${PAIR_SECS:=150}"
: "${ALL_THREE_SECS:=180}"
: "${OUTPUT_DIR:=./benchmark-live-results}"
: "${SYSTEM_SAMPLE_INTERVAL_SECS:=5}"
: "${CAPTURE_MODES:=kernel pcap}"
: "${RUNS_PER_MODE:=1}"
: "${INGRESS_IFACE:=}"
: "${EXTRA_INGRESS_IFACES:=}"
: "${EXTRA_EGRESS_IFACES:=}"
: "${EGRESS_IFACE:=}"
: "${BASELINE_DIR:=/var/lib/ddos_stage1}"
: "${REMOTE_DIR:=/root/.flod_benchmark}"
: "${ATTACK_SWEEP_SECS:=0}"
: "${COVERAGE_SECS:=0}"
: "${TYPE_GAP_SECS:=30}"
: "${TTL_REPEATS:=0}"
: "${TTL_REPEAT_SECS:=150}"
: "${PATH_SHIFT_SECS:=0}"
PATH_SHIFT_APPLIED=0
: "${PATH_SHIFT_NETEM:=delay 40ms 10ms loss 0.5%}"
: "${PATH_SHIFT_IFACE:=eth0}"
: "${ATTACK_SOURCE_FILE:=}"
: "${ATTACK_SOURCES_MIN:=30}"
: "${ATTACK_SOURCES_MAX:=40}"
: "${CALIBRATE:=off}"
: "${CALIBRATE_WINDOWS:=1000}"
: "${CALIBRATE_TIMEOUT_MINS:=30}"
: "${CALIBRATE_ACCEPT_FLAGGED:=0}"
: "${CALIBRATE_MAX_APPLIES:=3}"
: "${CALIBRATE_FIXED_FLAGS:=}"
: "${FIREWALL_SELECTION:=}"
FLOORS_LINE_RE='^--rate-sigma-floor [0-9]+(\.[0-9]+)?( --entropy-sigma-floor [0-9]+(\.[0-9]+)?)?( --rate-sigma-floor-ratio [0-9]+(\.[0-9]+)?)?( --entropy-sigma-ceiling [0-9]+(\.[0-9]+)?)?$'
: "${NORMAL_SOURCE_FILE:=}"
: "${FLASHCROWD_SOURCE_FILE:=}"
: "${IDLE_INGRESS_MAX_PPS:=300}"
: "${LATENCY_PROBE_TARGET:=}"
: "${LATENCY_PROBE_HOST:=${NORMAL_HOST:-}}"
: "${LATENCY_PROBE_SSH_KEY:=${NORMAL_SSH_KEY:-}}"
: "${LATENCY_PROBE_INTERVAL_SECS:=0.2}"
: "${LIMIT_STEPS_PPS:=}"
: "${LIMIT_PROFILES:=small large}"
: "${LIMIT_PAYLOAD_small:=0}"
: "${LIMIT_PAYLOAD_large:=1400}"
: "${LIMIT_STEP_SECS:=30}"
: "${LIMIT_GAP_SECS:=20}"
: "${LIMIT_HOST:=${ATTACK_HOST:-}}"
: "${LIMIT_SSH_KEY:=${ATTACK_SSH_KEY:-}}"
: "${LIMIT_HOST_2:=}"
: "${LIMIT_SSH_KEY_2:=}"
: "${LIMIT_START_CMD:=}"
: "${LIMIT_STOP_CMD:=}"
: "${UNPROTECTED_SETTLE_SECS:=60}"
: "${HOST_SAMPLE_INTERVAL_SECS:=1}"
: "${HOST_SAMPLE_GATEWAY:=1}"
: "${HOST_SAMPLE_LABELS:=}"
: "${CLIENT_PROBE_URLS:=}"
: "${CLIENT_PROBE_HOST:=${NORMAL_HOST:-}}"
: "${CLIENT_PROBE_SSH_KEY:=${NORMAL_SSH_KEY:-}}"
: "${CLIENT_PROBE_INTERVAL_SECS:=1}"
: "${CLIENT_PROBE_TIMEOUT_SECS:=3}"
: "${RECORD_PCAP:=0}"
: "${MAX_PCAP_MB:=1500}"
: "${PCAP_FILE_MB:=100}"
: "${PCAP_ROTATE_SECS:=300}"
: "${PCAP_SNAPLEN:=256}"

# The generator start and stop commands are shell you wrote, run over SSH on
# the generator hosts, and this file is sourced as shell, so keep it out of
# reach of anyone you do not trust. Every other value below ends up in a
# command line on the gateway, which runs as root, so each one is checked
# against a strict pattern before anything runs.
config_error() { echo "Config error: $*" >&2; exit 1; }
host_var() { local n="HOST_${1}_${2}"; printf '%s' "${!n:-}"; }
check_value() { [[ "$2" =~ $3 ]] || config_error "$1 has an invalid value: '$2'"; }
validate_config() {
    local unit_re='^[A-Za-z0-9@:._-]{1,100}$' set_re='^[A-Za-z0-9_.-]{1,31}$'
    local iface_re='^[A-Za-z0-9_.:-]{1,15}$' path_re='^/[A-Za-z0-9_./-]{1,200}$'
    local host_re='^[A-Za-z0-9._@-]{1,100}$' key_re='^[A-Za-z0-9_./~-]{1,200}$'
    local name mode
    check_value GATEWAY_HOST "$GATEWAY_HOST" "$host_re"
    check_value GATEWAY_SSH_KEY "$GATEWAY_SSH_KEY" "$key_re"
    check_value STAGE1_UNIT "$STAGE1_UNIT" "$unit_re"
    check_value STAGE2_UNIT "$STAGE2_UNIT" "$unit_re"
    check_value BLOCKLIST_SET "$BLOCKLIST_SET" "$set_re"
    check_value RATELIMIT_SET "$RATELIMIT_SET" "$set_re"
    check_value TARGET_IPS "$TARGET_IPS" '^[0-9A-Fa-f:.,]+$'
    [ -z "$INGRESS_IFACE" ] || check_value INGRESS_IFACE "$INGRESS_IFACE" "$iface_re"
    [ -z "$EGRESS_IFACE" ] || check_value EGRESS_IFACE "$EGRESS_IFACE" "$iface_re"
    local extra
    for extra in $EXTRA_INGRESS_IFACES; do
        check_value EXTRA_INGRESS_IFACES "$extra" "$iface_re"
        [ "$extra" != "$INGRESS_IFACE" ] || config_error "EXTRA_INGRESS_IFACES repeats INGRESS_IFACE ($extra)"
    done
    for extra in $EXTRA_EGRESS_IFACES; do
        check_value EXTRA_EGRESS_IFACES "$extra" "$iface_re"
        [ "$extra" != "$EGRESS_IFACE" ] || config_error "EXTRA_EGRESS_IFACES repeats EGRESS_IFACE ($extra)"
        case " $INGRESS_IFACE $EXTRA_INGRESS_IFACES " in *" $extra "*) config_error "EXTRA_EGRESS_IFACES lists an ingress interface ($extra)";; esac
    done
    for name in BASELINE_DIR REMOTE_DIR; do
        check_value "$name" "${!name}" "$path_re"
        case "${!name}" in *..*|/) config_error "$name has an invalid value: '${!name}'" ;; esac
    done
    for name in WARMUP_TIMEOUT_SECS NORMAL_SECS FLASHCROWD_SECS ATTACK_SECS PAIR_SECS \
                ALL_THREE_SECS SYSTEM_SAMPLE_INTERVAL_SECS RUNS_PER_MODE IDLE_INGRESS_MAX_PPS; do
        check_value "$name" "${!name}" '^[0-9]{1,6}$'
    done
    [ "$RUNS_PER_MODE" -ge 1 ] || config_error "RUNS_PER_MODE must be at least 1"
    for mode in $CAPTURE_MODES; do
        [[ "$mode" =~ ^(pcap|kernel|off)$ ]] || config_error "CAPTURE_MODES holds '$mode', expected pcap, kernel or off (the unprotected control)"
    done
    [[ "$CALIBRATE" =~ ^(off|measure|apply|fixed)$ ]] || config_error "CALIBRATE is '$CALIBRATE', expected off, measure, apply or fixed"
    if [ "$CALIBRATE" = fixed ] && ! [[ "$CALIBRATE_FIXED_FLAGS" =~ $FLOORS_LINE_RE ]]; then
        config_error "CALIBRATE=fixed needs CALIBRATE_FIXED_FLAGS in the form '--rate-sigma-floor N [--entropy-sigma-floor N] [--rate-sigma-floor-ratio N] [--entropy-sigma-ceiling N]'"
    fi
    [ -z "$FIREWALL_SELECTION" ] || check_value FIREWALL_SELECTION "$FIREWALL_SELECTION" '^[A-Za-z0-9,+-]{1,80}$'
    [ "$FIREWALL_SELECTION" != "ask" ] || config_error "FIREWALL_SELECTION ask needs a terminal, use auto, all or backend names"
    for name in CALIBRATE_WINDOWS CALIBRATE_TIMEOUT_MINS; do
        check_value "$name" "${!name}" '^[0-9]{1,6}$'
    done
    [ "$CALIBRATE_WINDOWS" -ge 2 ] || config_error "CALIBRATE_WINDOWS must be at least 2"
    check_value CALIBRATE_MAX_APPLIES "$CALIBRATE_MAX_APPLIES" '^[1-5]$'
    check_value TTL_REPEATS "$TTL_REPEATS" '^[0-9]{1,3}$'
    check_value TTL_REPEAT_SECS "$TTL_REPEAT_SECS" '^[0-9]{1,6}$'
    check_value PATH_SHIFT_SECS "$PATH_SHIFT_SECS" '^[0-9]{1,6}$'
    check_value PATH_SHIFT_NETEM "$PATH_SHIFT_NETEM" '^[a-z0-9 .%]{1,80}$'
    check_value PATH_SHIFT_IFACE "$PATH_SHIFT_IFACE" '^[a-z0-9]{1,15}$'
    for name in ATTACK_SWEEP_SECS COVERAGE_SECS TYPE_GAP_SECS ATTACK_SOURCES_MIN ATTACK_SOURCES_MAX; do
        check_value "$name" "${!name}" '^[0-9]{1,6}$'
    done
    for name in ATTACK_SOURCE_FILE NORMAL_SOURCE_FILE FLASHCROWD_SOURCE_FILE; do
        [ -z "${!name}" ] || check_value "$name" "${!name}" "$path_re"
    done
    for name in NORMAL_VARIANTS FLASHCROWD_VARIANTS ATTACK_VARIANTS; do
        for mode in ${!name:-}; do
            [[ "$mode" =~ ^[a-z0-9_]{1,20}$ ]] || config_error "$name holds '$mode', names use lowercase letters, digits and underscores"
        done
    done
    for name in NORMAL_HOST NORMAL_HOST_2 FLASHCROWD_HOST FLASHCROWD_HOST_2 ATTACK_HOST \
                LATENCY_PROBE_HOST LIMIT_HOST LIMIT_HOST_2; do
        [ -z "${!name:-}" ] || check_value "$name" "${!name}" "$host_re"
    done
    for name in NORMAL_SSH_KEY NORMAL_SSH_KEY_2 FLASHCROWD_SSH_KEY FLASHCROWD_SSH_KEY_2 ATTACK_SSH_KEY \
                LATENCY_PROBE_SSH_KEY LIMIT_SSH_KEY LIMIT_SSH_KEY_2; do
        [ -z "${!name:-}" ] || check_value "$name" "${!name}" "$key_re"
    done
    check_value RECORD_PCAP "$RECORD_PCAP" '^[01]$'
    for name in MAX_PCAP_MB PCAP_FILE_MB PCAP_ROTATE_SECS PCAP_SNAPLEN; do
        check_value "$name" "${!name}" '^[0-9]{1,6}$'
        [ "${!name}" -ge 1 ] || config_error "$name must be at least 1"
    done
    [ "$PCAP_FILE_MB" -le "$MAX_PCAP_MB" ] || config_error "PCAP_FILE_MB must not exceed MAX_PCAP_MB"
    for name in UNPROTECTED_SETTLE_SECS HOST_SAMPLE_GATEWAY; do
        check_value "$name" "${!name}" '^[0-9]{1,6}$'
    done
    for name in HOST_SAMPLE_INTERVAL_SECS CLIENT_PROBE_INTERVAL_SECS CLIENT_PROBE_TIMEOUT_SECS; do
        check_value "$name" "${!name}" '^[0-9]{1,3}(\.[0-9]{1,3})?$'
    done
    for name in $HOST_SAMPLE_LABELS; do
        [[ "$name" =~ ^[a-z0-9]{1,20}$ ]] || config_error "HOST_SAMPLE_LABELS holds '$name', labels use lowercase letters and digits"
        [ "$name" != gateway ] || config_error "HOST_SAMPLE_LABELS must not list gateway, set HOST_SAMPLE_GATEWAY=1 instead"
        check_value "HOST_${name}_HOST" "$(host_var "$name" HOST)" "$host_re"
        check_value "HOST_${name}_SSH_KEY" "$(host_var "$name" SSH_KEY)" "$key_re"
        [ -z "$(host_var "$name" IFACES)" ] || check_value "HOST_${name}_IFACES" "$(host_var "$name" IFACES)" '^[A-Za-z0-9_.:,-]{1,100}$'
    done
    if [ -n "$CLIENT_PROBE_URLS" ]; then
        for name in $CLIENT_PROBE_URLS; do
            check_value CLIENT_PROBE_URLS "$name" '^https?://[A-Za-z0-9:/._?=&%-]{1,200}$'
        done
        [ -n "$CLIENT_PROBE_HOST" ] && [ -n "$CLIENT_PROBE_SSH_KEY" ] \
            || config_error "CLIENT_PROBE_URLS needs CLIENT_PROBE_HOST and CLIENT_PROBE_SSH_KEY (or NORMAL_HOST and NORMAL_SSH_KEY)"
        check_value CLIENT_PROBE_HOST "$CLIENT_PROBE_HOST" "$host_re"
        check_value CLIENT_PROBE_SSH_KEY "$CLIENT_PROBE_SSH_KEY" "$key_re"
    fi
    if [ -n "$LATENCY_PROBE_TARGET" ]; then
        check_value LATENCY_PROBE_TARGET "$LATENCY_PROBE_TARGET" '^[0-9A-Fa-f:.]{2,45}$'
        check_value LATENCY_PROBE_INTERVAL_SECS "$LATENCY_PROBE_INTERVAL_SECS" '^[0-9]{1,3}(\.[0-9]{1,3})?$'
        [ -n "$LATENCY_PROBE_HOST" ] && [ -n "$LATENCY_PROBE_SSH_KEY" ] \
            || config_error "LATENCY_PROBE_TARGET needs LATENCY_PROBE_HOST and LATENCY_PROBE_SSH_KEY (or NORMAL_HOST and NORMAL_SSH_KEY)"
    fi
    if [ -n "$LIMIT_STEPS_PPS" ]; then
        check_value LIMIT_STEPS_PPS "$LIMIT_STEPS_PPS" '^([0-9]{1,9}|max)( ([0-9]{1,9}|max))*$'
        for name in LIMIT_STEP_SECS LIMIT_GAP_SECS; do
            check_value "$name" "${!name}" '^[0-9]{1,5}$'
        done
        [ "$LIMIT_STEP_SECS" -ge 10 ] || config_error "LIMIT_STEP_SECS must be at least 10, the sampler needs several samples a step"
        for mode in $LIMIT_PROFILES; do
            check_value LIMIT_PROFILES "$mode" '^[a-z0-9]{1,10}$'
            name="LIMIT_PAYLOAD_$mode"
            [ -n "${!name:-}" ] || config_error "$name is not set, every profile in LIMIT_PROFILES needs a payload size in bytes"
            check_value "$name" "${!name}" '^[0-9]{1,5}$'
        done
        [ -n "$LIMIT_PROFILES" ] || config_error "LIMIT_PROFILES is empty"
        [ -n "$LIMIT_HOST" ] && [ -n "$LIMIT_SSH_KEY" ] \
            || config_error "LIMIT_STEPS_PPS needs LIMIT_HOST and LIMIT_SSH_KEY (or ATTACK_HOST and ATTACK_SSH_KEY)"
        [ -z "$LIMIT_HOST_2" ] || [ -n "$LIMIT_SSH_KEY_2" ] || config_error "LIMIT_HOST_2 needs LIMIT_SSH_KEY_2"
        [ -n "$LIMIT_START_CMD" ] && [ -n "$LIMIT_STOP_CMD" ] \
            || config_error "LIMIT_STEPS_PPS needs LIMIT_START_CMD and LIMIT_STOP_CMD"
    fi
}
validate_config

GW_SSH="ssh -i $GATEWAY_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10 -o ServerAliveInterval=30 -o ServerAliveCountMax=8 $GATEWAY_HOST"
GW_SCP="scp -i $GATEWAY_SSH_KEY -o BatchMode=yes -o ConnectTimeout=10"
mkdir -p "$OUTPUT_DIR"
# Two drivers on the same gateway and generators start and stop each other's
# traffic and restart the sensor under each other. The lock is held until this
# process exits.
exec 9>"$OUTPUT_DIR/.benchmark.lock"
if ! flock -n 9; then
    echo "ERROR: another benchmark_live.sh is already running from $OUTPUT_DIR. Wait for it or stop it first." >&2
    exit 1
fi
SESSION_DIR="$OUTPUT_DIR/session_$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$SESSION_DIR"

log() { echo "[$(date +%H:%M:%S)] $*"; }

# A sampler already running on the gateway means a benchmark is in progress
# (possibly from another workstation), or one died without cleaning up.
check_no_other_run() {
    if $GW_SSH "pgrep -f '[s]ystem_sampler.sh' >/dev/null" 2>/dev/null; then
        log "ERROR: a benchmark sampler is already running on the gateway. Another benchmark is in progress, or one ended without cleaning up (pkill -f '[s]ystem_sampler.sh' on the gateway)."
        exit 1
    fi
}

# Set per run by run_session.
PHASES_FILE=""
FIREWALL_TSV=""

HELPER_LOCAL="$(dirname "$0")/benchmark_mode_switch.sh"
HELPER_REMOTE="$REMOTE_DIR/mode_switch.sh"

mark_phase() {
    local name="$1" out ts
    out=$($GW_SSH "$HELPER_REMOTE snapshot")
    ts=$(printf '%s\n' "$out" | head -1)
    echo -e "${name}\t${ts}" >> "$PHASES_FILE"
    printf '%s\n' "$out" | tail -n +2 | while IFS= read -r row; do
        printf '%s\t%s\t%s\n' "$name" "$ts" "$row" >> "$FIREWALL_TSV"
    done
    log "phase '$name' begins at $ts UTC"
}

ssh_retry() {
    local desc="$1"; shift
    local tries=0 rc
    while true; do
        "$@"
        rc=$?
        if [ "$rc" -ne 255 ]; then return "$rc"; fi
        tries=$((tries + 1))
        if [ "$tries" -ge 4 ]; then
            log "WARNING: ssh connection failed $tries times ($desc), giving up"
            return 255
        fi
        log "ssh connection failed (rc=255), retrying in 5s ($desc, attempt $((tries+1))/4)"
        sleep 5
    done
}

run_remote() {
    # run_remote <host> <key> <command...>
    local host="$1" key="$2"; shift 2
    ssh_retry "$host: $*" ssh -n -i "$key" -o BatchMode=yes -o ConnectTimeout=10 "$host" "$@"
}

# --- Traffic classes and their variants. Each class (NORMAL, FLASHCROWD,
# ATTACK) has a list of named variants, for example two Normal request
# patterns or five attack types, so the traffic does not repeat the same
# pattern in every phase and run. A class without a variant list uses its
# plain START_CMD and STOP_CMD as one variant called "default". A variant
# "bursty" of NORMAL reads NORMAL_V_bursty_START_CMD, NORMAL_V_bursty_STOP_CMD
# (falling back to NORMAL_STOP_CMD), the _2 forms for a second generator host,
# and NORMAL_V_bursty_DESC for the report.
#
# Every time a class is started, the next variant in its list is chosen,
# offset by the run number, so run 2 begins where run 1's rotation left the
# list. Both backends see the same sequence for the same run number, which
# keeps the comparison fair. A generator that stays active across a phase
# transition is left alone and keeps running. ---
get_var() { local n="$1"; printf '%s' "${!n:-${2:-}}"; }
variant_var() {
    if [ "$2" = default ]; then echo "${1}_${3}"; else echo "${1}_V_${2}_${3}"; fi
}
RUN_INDEX=1
FORCE_ATTACK_VARIANT=""
FORCE_NORMAL_VARIANT=""
FORCE_FLASHCROWD_VARIANT=""
NORMAL_STARTS=0; FLASHCROWD_STARTS=0; ATTACK_STARTS=0
RUNNING_NORMAL=""; RUNNING_FLASHCROWD=""; RUNNING_ATTACK=""

next_variant() {
    # next_variant <CLASS> <starts so far>
    local class="$1" starts="$2" list
    if [ "$class" = ATTACK ] && [ -n "$FORCE_ATTACK_VARIANT" ]; then echo "$FORCE_ATTACK_VARIANT"; return; fi
    if [ "$class" = NORMAL ] && [ -n "$FORCE_NORMAL_VARIANT" ]; then echo "$FORCE_NORMAL_VARIANT"; return; fi
    if [ "$class" = FLASHCROWD ] && [ -n "$FORCE_FLASHCROWD_VARIANT" ]; then echo "$FORCE_FLASHCROWD_VARIANT"; return; fi
    read -ra list <<< "$(get_var "${class}_VARIANTS" default)"
    echo "${list[$(( (starts + RUN_INDEX - 1) % ${#list[@]} ))]}"
}

start_class() {
    # start_class <CLASS> <variant>
    local class="$1" v="$2" cmd cmd2
    cmd=$(get_var "$(variant_var "$class" "$v" START_CMD)")
    cmd2=$(get_var "$(variant_var "$class" "$v" START_CMD_2)")
    if [ -n "$cmd" ]; then run_remote "$(get_var "${class}_HOST")" "$(get_var "${class}_SSH_KEY")" "$cmd"; fi
    if [ -n "$cmd2" ]; then run_remote "$(get_var "${class}_HOST_2")" "$(get_var "${class}_SSH_KEY_2")" "$cmd2"; fi
}

stop_class() {
    # stop_class <CLASS> <variant>
    local class="$1" v="${2:-default}" cmd cmd2
    cmd=$(get_var "$(variant_var "$class" "$v" STOP_CMD)" "$(get_var "${class}_STOP_CMD")")
    cmd2=$(get_var "$(variant_var "$class" "$v" STOP_CMD_2)" "$(get_var "${class}_STOP_CMD_2")")
    if [ -n "$cmd" ]; then run_remote "$(get_var "${class}_HOST")" "$(get_var "${class}_SSH_KEY")" "$cmd"; fi
    if [ -n "$cmd2" ]; then run_remote "$(get_var "${class}_HOST_2")" "$(get_var "${class}_SSH_KEY_2")" "$cmd2"; fi
}

stop_normal() { stop_class NORMAL "${RUNNING_NORMAL:-default}"; }
stop_flashcrowd() { stop_class FLASHCROWD "${RUNNING_FLASHCROWD:-default}"; }
stop_attack() { stop_class ATTACK "${RUNNING_ATTACK:-default}"; }

variant_description() {
    # variant_description <CLASS> <variant>
    local d
    d=$(get_var "$(variant_var "$1" "$2" DESC)")
    printf '%s' "${d//[$'\t\n']/ }"
}

# count_sources <host> <key> <file>: number of non-empty lines in a source
# address file on a generator host, empty if it cannot be read.
count_sources() {
    run_remote "$1" "$2" "grep -c . '$3'" 2>/dev/null | tr -d '[:space:]'
}

# The gateway forwards traffic to the targets out of the egress interface. If
# that interface has no IPv4 address the gateway cannot forward, the targets
# receive nothing, and every phase of the session would measure that failure
# and not the system. Seen on 2026-09-19, when a NetworkManager profile kept
# taking the interface down.
check_egress_interface() {
    [ -n "$EGRESS_IFACE" ] || return 0
    if ! $GW_SSH "ip -4 -br addr show dev '$EGRESS_IFACE' | grep -q ' [0-9]'" >/dev/null 2>&1; then
        log "ERROR: $EGRESS_IFACE has no IPv4 address on the gateway, so it cannot forward to the targets. Fix that before running."
        exit 1
    fi
    log "Egress interface $EGRESS_IFACE has an address"
}

# A generator left running by an interrupted session keeps sending after its
# driver is gone, and warm-up and calibration would learn it as Normal. Stop
# every class, wait, and refuse to start while the ingress interface still
# carries more than IDLE_INGRESS_MAX_PPS packets a second.
check_idle_ingress() {
    [ -n "$INGRESS_IFACE" ] || return 0
    local iface counter first second pps ifaces="$INGRESS_IFACE $EXTRA_INGRESS_IFACES"
    local -A before=()
    stop_class NORMAL; stop_class FLASHCROWD; stop_class ATTACK
    sleep 10
    for iface in $ifaces; do
        counter="/sys/class/net/$iface/statistics/rx_packets"
        first=$($GW_SSH "cat $counter" 2>/dev/null | tr -d '[:space:]')
        if ! [[ "$first" =~ ^[0-9]+$ ]]; then
            log "ERROR: could not read $counter on the gateway"
            exit 1
        fi
        before[$iface]=$first
    done
    sleep 10
    for iface in $ifaces; do
        counter="/sys/class/net/$iface/statistics/rx_packets"
        second=$($GW_SSH "cat $counter" 2>/dev/null | tr -d '[:space:]')
        if ! [[ "$second" =~ ^[0-9]+$ ]]; then
            log "ERROR: could not read $counter on the gateway"
            exit 1
        fi
        pps=$(( (second - ${before[$iface]}) / 10 ))
        if [ "$pps" -gt "$IDLE_INGRESS_MAX_PPS" ]; then
            log "ERROR: $iface carries $pps packets a second with every generator stopped (limit $IDLE_INGRESS_MAX_PPS). Find the traffic source before running: calibration would learn it as Normal."
            exit 1
        fi
        log "Ingress interface $iface is idle ($pps packets a second)"
    done
}

# The attack's spread of source addresses decides how much entropy separates
# it from Normal and Flash Crowd traffic, so the count is checked against the
# configured range before anything runs, and recorded with each run.
ATTACK_SOURCES=""
check_attack_sources() {
    if [ -n "$ATTACK_SOURCE_FILE" ]; then
        ATTACK_SOURCES=$(count_sources "$ATTACK_HOST" "$ATTACK_SSH_KEY" "$ATTACK_SOURCE_FILE")
        if ! [[ "$ATTACK_SOURCES" =~ ^[0-9]+$ ]]; then
            log "ERROR: could not count the attack source addresses in $ATTACK_SOURCE_FILE on $ATTACK_HOST"
            exit 1
        fi
        if [ "$ATTACK_SOURCES" -lt "$ATTACK_SOURCES_MIN" ] || [ "$ATTACK_SOURCES" -gt "$ATTACK_SOURCES_MAX" ]; then
            log "ERROR: $ATTACK_SOURCE_FILE holds $ATTACK_SOURCES addresses, outside the allowed $ATTACK_SOURCES_MIN to $ATTACK_SOURCES_MAX"
            exit 1
        fi
        log "Attack source addresses: $ATTACK_SOURCES"
    fi
    NORMAL_SOURCES=""; FLASHCROWD_SOURCES=""
    if [ -n "$NORMAL_SOURCE_FILE" ]; then NORMAL_SOURCES=$(count_sources "$NORMAL_HOST" "$NORMAL_SSH_KEY" "$NORMAL_SOURCE_FILE"); fi
    if [ -n "$FLASHCROWD_SOURCE_FILE" ]; then FLASHCROWD_SOURCES=$(count_sources "$FLASHCROWD_HOST" "$FLASHCROWD_SSH_KEY" "$FLASHCROWD_SOURCE_FILE"); fi
}

# --- System-health sampling on the gateway itself: CPU time, context
# switches, and memory for both services, system wide CPU, and network
# interface counters, polled independently of the traffic phases so a
# session shows whether the pipeline stayed healthy under load as well as
# what it classified. Runs the whole run, started before Phase 1 and stopped
# only once all phases are done. ---
SAMPLER_LOCAL="$(dirname "$0")/benchmark_system_sampler.sh"
SAMPLER_REMOTE="$REMOTE_DIR/system_sampler.sh"
SAMPLER_PIDFILE="$REMOTE_DIR/system_sampler.pid"
SAMPLER_OUT_REMOTE="$REMOTE_DIR/system_samples.csv"
SAMPLER_LOG_REMOTE="$REMOTE_DIR/system_sampler.log"
start_system_sampling() {
    if ! $GW_SCP "$SAMPLER_LOCAL" "$GATEWAY_HOST:$SAMPLER_REMOTE" >/dev/null 2>&1; then
        log "WARNING: could not copy $SAMPLER_LOCAL to the gateway, system-health sampling will be skipped"
        return
    fi
    $GW_SSH "chmod +x $SAMPLER_REMOTE; nohup $SAMPLER_REMOTE $SYSTEM_SAMPLE_INTERVAL_SECS $STAGE1_UNIT $STAGE2_UNIT $SAMPLER_OUT_REMOTE '$INGRESS_IFACE' '$EGRESS_IFACE' '$EXTRA_INGRESS_IFACES' '$EXTRA_EGRESS_IFACES' >$SAMPLER_LOG_REMOTE 2>&1 & echo \$! > $SAMPLER_PIDFILE" >/dev/null 2>&1
    log "system-health sampler started (interval ${SYSTEM_SAMPLE_INTERVAL_SECS}s)"
}
stop_system_sampling() {
    $GW_SSH "kill \$(cat $SAMPLER_PIDFILE 2>/dev/null) 2>/dev/null; pkill -f '[s]ystem_sampler.sh' 2>/dev/null" >/dev/null 2>&1
    log "system-health sampler stopped"
}

# Optional packet recording. tcpdump runs on the gateway on each ingress
# interface, rotating files that are gzipped as they close. A watcher stops
# every tcpdump once the directory reaches MAX_PCAP_MB. Only the PIDs started
# here are signalled. A recording failure is logged and never fails the run.
PCAP_REMOTE_DIR=""
PCAP_WATCH='d=$1; cap=$2; shift 2
while :; do
    a=0
    for p in "$@"; do kill -0 "$p" 2>/dev/null && a=1; done
    [ "$a" = 1 ] || exit 0
    u=$(du -sm "$d" | cut -f1)
    if [ "${u:-0}" -ge "$cap" ]; then
        for p in "$@"; do
            [ "$(cat /proc/$p/comm 2>/dev/null)" = tcpdump ] && kill -TERM "$p" 2>/dev/null
        done
        echo capped > "$d/capped.txt"
        exit 0
    fi
    sleep 2
done'
start_pcap() {
    PCAP_REMOTE_DIR=""
    [ "$RECORD_PCAP" = 1 ] || return 0
    local mode="$1" run="$2" iface cmd d ifaces="$INGRESS_IFACE $EXTRA_INGRESS_IFACES"
    if [ -z "$INGRESS_IFACE" ]; then
        log "WARNING: RECORD_PCAP needs INGRESS_IFACE, recording is off"
        return 0
    fi
    d="$REMOTE_DIR/pcap_${mode}_run${run}"
    cmd="umask 077; TD=\$(command -v tcpdump) && GZ=\$(command -v gzip) || exit 2; rm -rf '$d'; mkdir -p -m 700 '$d' || exit 1; pids=''; "
    for iface in $ifaces; do
        cmd+="nohup \"\$TD\" -i '$iface' -nn -s $PCAP_SNAPLEN -Z root -G $PCAP_ROTATE_SECS -C $PCAP_FILE_MB -z \"\$GZ\" -w '$d/${iface}_%Y%m%dT%H%M%S.pcap' >'$d/$iface.log' 2>&1 </dev/null & echo \$! > '$d/$iface.pid'; pids=\"\$pids \$!\"; "
    done
    cmd+="nohup sh -c '$PCAP_WATCH' sh '$d' $MAX_PCAP_MB \$pids >/dev/null 2>&1 </dev/null & echo \$! > '$d/watcher.pid'"
    if $GW_SSH "$cmd" >/dev/null 2>&1; then
        PCAP_REMOTE_DIR="$d"
        log "packet recording started on: $ifaces (cap ${MAX_PCAP_MB} MB, files of ${PCAP_FILE_MB} MB or ${PCAP_ROTATE_SECS}s)"
    else
        log "WARNING: packet recording could not start (tcpdump or gzip missing, or no write access), continuing without it"
    fi
    return 0
}
# stop_pcap <run-dir>: stops the recorders, compresses the last files, writes
# the phase manifest and copies the folder into the run directory.
stop_pcap() {
    [ -n "$PCAP_REMOTE_DIR" ] || return 0
    local dir="${1:-}" d="$PCAP_REMOTE_DIR" name ts s e next_ts mode_name capmode
    PCAP_REMOTE_DIR=""
    $GW_SSH "for f in '$d'/*.pid; do p=\$(cat \"\$f\" 2>/dev/null); case \"\$(cat /proc/\$p/comm 2>/dev/null)\" in tcpdump|sh) kill -TERM \"\$p\" 2>/dev/null;; esac; done; sleep 3; find '$d' -maxdepth 1 -type f -regex '.*\\.pcap[0-9]*' -exec gzip -f {} +; rm -f '$d'/*.pid; true" >/dev/null 2>&1
    [ -n "$dir" ] || return 0
    mkdir -p "$dir/pcap" 2>/dev/null || return 0
    capmode=$(basename "$d"); capmode="${capmode#pcap_}"; capmode="${capmode%_run*}"
    if [ -s "$PHASES_FILE" ]; then
        {
            printf 'phase\tstart_epoch\tend_epoch\tcapture_mode\n'
            while IFS=$'\t' read -r name ts; do
                [ -n "$name" ] || continue
                s=$(date -u -d "$ts UTC" +%s.%N 2>/dev/null) || continue
                if [ -n "${prev_name:-}" ]; then
                    printf '%s\t%s\t%s\t%s\n' "$prev_name" "$prev_s" "$s" "$capmode"
                fi
                prev_name="$name"; prev_s="$s"
            done < "$PHASES_FILE"
            unset prev_name prev_s
        } > "$dir/pcap/phase_manifest.tsv" 2>/dev/null
    fi
    if $GW_SSH "tar -C '$d' -cf - ." 2>/dev/null | tar -xf - -C "$dir/pcap" 2>/dev/null; then
        $GW_SSH "rm -rf '$d'" >/dev/null 2>&1
        log "packet recording copied to $dir/pcap ($(du -sh "$dir/pcap" 2>/dev/null | cut -f1))"
    else
        log "WARNING: could not copy the packet recording, it stays on the gateway in $d"
    fi
    return 0
}

# --- Packet latency through the gateway. A probe on a generator host sends one
# ICMP echo at a time to LATENCY_PROBE_TARGET, which sits behind the gateway,
# for the whole run, and logs the round trip. The probe host's clock is
# compared with the gateway's at the start so the analysis can place each probe
# in a phase. Off when LATENCY_PROBE_TARGET is empty. ---
PROBE_LOCAL="$(dirname "$0")/benchmark_latency_probe.sh"
PROBE_REMOTE="$REMOTE_DIR/latency_probe.sh"
PROBE_OUT_REMOTE="$REMOTE_DIR/probe_rtt.csv"
PROBE_PIDFILE="$REMOTE_DIR/latency_probe.pid"
PROBE_CLOCK_OFFSET=""
PROBE_RUNNING=0
start_latency_probe() {
    [ -n "$LATENCY_PROBE_TARGET" ] || return 0
    local g1 p g2
    run_remote "$LATENCY_PROBE_HOST" "$LATENCY_PROBE_SSH_KEY" "umask 077; mkdir -p -m 700 '$REMOTE_DIR'; pkill -f '[l]atency_probe.sh' 2>/dev/null; true" >/dev/null 2>&1
    if ! scp -i "$LATENCY_PROBE_SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 "$PROBE_LOCAL" "$LATENCY_PROBE_HOST:$PROBE_REMOTE" >/dev/null 2>&1; then
        log "WARNING: could not copy $PROBE_LOCAL to $LATENCY_PROBE_HOST, the latency probe is off for this run"
        return
    fi
    g1=$($GW_SSH "date +%s" 2>/dev/null | tr -d '[:space:]')
    p=$(run_remote "$LATENCY_PROBE_HOST" "$LATENCY_PROBE_SSH_KEY" "date +%s" 2>/dev/null | tr -d '[:space:]')
    g2=$($GW_SSH "date +%s" 2>/dev/null | tr -d '[:space:]')
    if [[ "$g1" =~ ^[0-9]+$ && "$p" =~ ^[0-9]+$ && "$g2" =~ ^[0-9]+$ ]]; then
        PROBE_CLOCK_OFFSET=$(( p - (g1 + g2) / 2 ))
    else
        PROBE_CLOCK_OFFSET=0
        log "WARNING: could not compare the probe host's clock with the gateway's, assuming no offset"
    fi
    run_remote "$LATENCY_PROBE_HOST" "$LATENCY_PROBE_SSH_KEY" "chmod +x '$PROBE_REMOTE'; nohup '$PROBE_REMOTE' '$LATENCY_PROBE_TARGET' '$LATENCY_PROBE_INTERVAL_SECS' '$PROBE_OUT_REMOTE' >/dev/null 2>&1 & echo \$! > '$PROBE_PIDFILE'" >/dev/null 2>&1
    PROBE_RUNNING=1
    log "latency probe started: $LATENCY_PROBE_HOST to $LATENCY_PROBE_TARGET every ${LATENCY_PROBE_INTERVAL_SECS}s (clock offset ${PROBE_CLOCK_OFFSET}s)"
}

# stop_latency_probe [<run-dir>]: stops the probe and, given a run directory,
# fetches its log there.
stop_latency_probe() {
    [ "$PROBE_RUNNING" -eq 1 ] || return 0
    run_remote "$LATENCY_PROBE_HOST" "$LATENCY_PROBE_SSH_KEY" "kill \$(cat '$PROBE_PIDFILE' 2>/dev/null) 2>/dev/null; pkill -f '[l]atency_probe.sh' 2>/dev/null; true" >/dev/null 2>&1
    if [ -n "${1:-}" ]; then
        run_remote "$LATENCY_PROBE_HOST" "$LATENCY_PROBE_SSH_KEY" "cat '$PROBE_OUT_REMOTE' 2>/dev/null" > "$1/probe_rtt.csv" 2>/dev/null
    fi
    run_remote "$LATENCY_PROBE_HOST" "$LATENCY_PROBE_SSH_KEY" "rm -f '$PROBE_REMOTE' '$PROBE_OUT_REMOTE' '$PROBE_PIDFILE'" >/dev/null 2>&1
    PROBE_RUNNING=0
    log "latency probe stopped"
}

# --- Gateway limit ladder. After the standard phases, a flood generator
# (LIMIT_START_CMD, run over SSH on LIMIT_HOST and optionally LIMIT_HOST_2)
# steps through LIMIT_STEPS_PPS for every profile in LIMIT_PROFILES, one step
# of LIMIT_STEP_SECS each. A profile is a payload size, so "small" finds the
# packets per second limit and "large" the bandwidth limit. Before each step
# enforcement is emptied and Stage 2 restarts, so blocks from the step before
# do not change what the next one measures. @PPS@ (this host's share of the
# step's rate, or max), @PAYLOAD@ and @SECS@ in the commands are replaced by
# validated numbers. ---
LIMITS_TSV=""

start_limit_generators() {
    # start_limit_generators <pps share or max> <payload bytes>
    local cmd="$LIMIT_START_CMD"
    cmd="${cmd//@PPS@/$1}"; cmd="${cmd//@PAYLOAD@/$2}"; cmd="${cmd//@SECS@/$((LIMIT_STEP_SECS + 5))}"
    run_remote "$LIMIT_HOST" "$LIMIT_SSH_KEY" "$cmd"
    if [ -n "$LIMIT_HOST_2" ]; then run_remote "$LIMIT_HOST_2" "$LIMIT_SSH_KEY_2" "$cmd"; fi
}

stop_limit_generators() {
    run_remote "$LIMIT_HOST" "$LIMIT_SSH_KEY" "$LIMIT_STOP_CMD"
    if [ -n "$LIMIT_HOST_2" ]; then run_remote "$LIMIT_HOST_2" "$LIMIT_SSH_KEY_2" "$LIMIT_STOP_CMD"; fi
}

run_limit_ladder() {
    [ -n "$LIMIT_STEPS_PPS" ] || return 0
    local profile pps payload gens=1 share name
    [ -z "$LIMIT_HOST_2" ] || gens=2
    stop_all_generators
    mark_phase "limit_gap_begin"
    for profile in $LIMIT_PROFILES; do
        name="LIMIT_PAYLOAD_$profile"; payload="${!name}"
        log "--- Gateway limit ladder: $profile packets ($payload byte payload) ---"
        for pps in $LIMIT_STEPS_PPS; do
            $GW_SSH "$HELPER_REMOTE reset-enforcement $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET" >/dev/null 2>&1
            sleep "$LIMIT_GAP_SECS"
            if [ "$pps" = max ]; then share=max; else share=$(( pps / gens )); [ "$share" -ge 1 ] || share=1; fi
            log "Limit step $profile at $pps packets/s for ${LIMIT_STEP_SECS}s"
            start_limit_generators "$share" "$payload"
            mark_phase "limit_${profile}_${pps}"
            printf 'limit_%s_%s\t%s\t%s\t%s\t%s\n' "$profile" "$pps" "$profile" "$pps" "$payload" "$gens" >> "$LIMITS_TSV"
            sleep "$LIMIT_STEP_SECS"
            stop_limit_generators
            mark_phase "limit_gap_${profile}_${pps}"
        done
    done
}

# --- Host level sampling on every device in the lab (the gateway, the victims,
# the generators) and a client probe, so a run records what each device
# experienced and not only what the gateway decided. Every sampler writes
# cumulative counters with its own host's clock, so each host's clock offset
# from the gateway is recorded for the analysis to line the phases up. ---
HOST_SAMPLER_LOCAL="$(dirname "$0")/benchmark_host_sampler.sh"
CLIENT_PROBE_LOCAL="$(dirname "$0")/benchmark_client_probe.sh"
HOSTS_RUNNING=""
CLIENT_PROBE_RUNNING=0
OFFSETS_TSV=""

# clock_offset <host> <key>: seconds the host's clock is ahead of the gateway's
clock_offset() {
    local g1 p g2
    g1=$($GW_SSH "date +%s" 2>/dev/null | tr -d '[:space:]')
    p=$(run_remote "$1" "$2" "date +%s" 2>/dev/null | tr -d '[:space:]')
    g2=$($GW_SSH "date +%s" 2>/dev/null | tr -d '[:space:]')
    if [[ "$g1" =~ ^[0-9]+$ && "$p" =~ ^[0-9]+$ && "$g2" =~ ^[0-9]+$ ]]; then
        echo $(( p - (g1 + g2) / 2 ))
    else
        echo 0
    fi
}

start_host_samplers() {
    local dir="$1" label host key ifaces off
    OFFSETS_TSV="$dir/clock_offsets.tsv"
    : > "$OFFSETS_TSV"
    mkdir -p "$dir/hosts"
    HOSTS_RUNNING=""
    if [ "$HOST_SAMPLE_GATEWAY" -eq 1 ]; then
        if $GW_SCP "$HOST_SAMPLER_LOCAL" "$GATEWAY_HOST:$REMOTE_DIR/host_sampler.sh" >/dev/null 2>&1; then
            $GW_SSH "chmod +x $REMOTE_DIR/host_sampler.sh; nohup $REMOTE_DIR/host_sampler.sh $HOST_SAMPLE_INTERVAL_SECS $REMOTE_DIR/host_samples.csv all >/dev/null 2>&1 & echo \$! > $REMOTE_DIR/host_sampler.pid" >/dev/null 2>&1
            printf 'gateway\t0\n' >> "$OFFSETS_TSV"
            HOSTS_RUNNING="gateway"
        else
            log "WARNING: could not copy the host sampler to the gateway, gateway host metrics are off"
        fi
    fi
    for label in $HOST_SAMPLE_LABELS; do
        host=$(host_var "$label" HOST); key=$(host_var "$label" SSH_KEY); ifaces=$(host_var "$label" IFACES)
        run_remote "$host" "$key" "umask 077; mkdir -p -m 700 '$REMOTE_DIR'; pkill -f '[h]ost_sampler.sh' 2>/dev/null; true" >/dev/null 2>&1
        if ! scp -i "$key" -o BatchMode=yes -o ConnectTimeout=10 "$HOST_SAMPLER_LOCAL" "$host:$REMOTE_DIR/host_sampler.sh" >/dev/null 2>&1; then
            log "WARNING: could not copy the host sampler to $label ($host), its metrics are off"
            continue
        fi
        off=$(clock_offset "$host" "$key")
        printf '%s\t%s\n' "$label" "$off" >> "$OFFSETS_TSV"
        run_remote "$host" "$key" "chmod +x '$REMOTE_DIR/host_sampler.sh'; nohup '$REMOTE_DIR/host_sampler.sh' '$HOST_SAMPLE_INTERVAL_SECS' '$REMOTE_DIR/host_samples.csv' '${ifaces:-all}' >/dev/null 2>&1 & echo \$! > '$REMOTE_DIR/host_sampler.pid'" >/dev/null 2>&1
        HOSTS_RUNNING="$HOSTS_RUNNING $label"
    done
    log "host samplers started on:${HOSTS_RUNNING:- none} (interval ${HOST_SAMPLE_INTERVAL_SECS}s)"
}

# stop_host_samplers [<run-dir>]: stops every sampler and, given a run
# directory, fetches the files there.
stop_host_samplers() {
    local dir="${1:-}" label host key
    for label in $HOSTS_RUNNING; do
        if [ "$label" = gateway ]; then
            $GW_SSH "kill \$(cat $REMOTE_DIR/host_sampler.pid 2>/dev/null) 2>/dev/null; pkill -f '[h]ost_sampler.sh' 2>/dev/null; true" >/dev/null 2>&1
            if [ -n "$dir" ]; then
                $GW_SSH "cat $REMOTE_DIR/host_samples.csv 2>/dev/null" > "$dir/hosts/gateway.csv" 2>/dev/null
                $GW_SSH "cat $REMOTE_DIR/host_samples.csv.net 2>/dev/null" > "$dir/hosts/gateway.csv.net" 2>/dev/null
            fi
            $GW_SSH "rm -f $REMOTE_DIR/host_sampler.sh $REMOTE_DIR/host_sampler.pid $REMOTE_DIR/host_samples.csv $REMOTE_DIR/host_samples.csv.net" >/dev/null 2>&1
        else
            host=$(host_var "$label" HOST); key=$(host_var "$label" SSH_KEY)
            run_remote "$host" "$key" "kill \$(cat '$REMOTE_DIR/host_sampler.pid' 2>/dev/null) 2>/dev/null; pkill -f '[h]ost_sampler.sh' 2>/dev/null; true" >/dev/null 2>&1
            if [ -n "$dir" ]; then
                run_remote "$host" "$key" "cat '$REMOTE_DIR/host_samples.csv' 2>/dev/null" > "$dir/hosts/$label.csv" 2>/dev/null
                run_remote "$host" "$key" "cat '$REMOTE_DIR/host_samples.csv.net' 2>/dev/null" > "$dir/hosts/$label.csv.net" 2>/dev/null
            fi
            run_remote "$host" "$key" "rm -f '$REMOTE_DIR/host_sampler.sh' '$REMOTE_DIR/host_sampler.pid' '$REMOTE_DIR/host_samples.csv' '$REMOTE_DIR/host_samples.csv.net'" >/dev/null 2>&1
        fi
    done
    HOSTS_RUNNING=""
    [ -z "$dir" ] || log "host samplers stopped"
}

CLIENT_PROBE_REMOTE="$REMOTE_DIR/client_probe.sh"
CLIENT_PROBE_OUT_REMOTE="$REMOTE_DIR/client_probe.csv"
CLIENT_PROBE_PIDFILE="$REMOTE_DIR/client_probe.pid"
start_client_probe() {
    [ -n "$CLIENT_PROBE_URLS" ] || return 0
    local off
    run_remote "$CLIENT_PROBE_HOST" "$CLIENT_PROBE_SSH_KEY" "umask 077; mkdir -p -m 700 '$REMOTE_DIR'; pkill -f '[c]lient_probe.sh' 2>/dev/null; true" >/dev/null 2>&1
    if ! scp -i "$CLIENT_PROBE_SSH_KEY" -o BatchMode=yes -o ConnectTimeout=10 "$CLIENT_PROBE_LOCAL" "$CLIENT_PROBE_HOST:$CLIENT_PROBE_REMOTE" >/dev/null 2>&1; then
        log "WARNING: could not copy the client probe to $CLIENT_PROBE_HOST, client metrics are off for this run"
        return
    fi
    off=$(clock_offset "$CLIENT_PROBE_HOST" "$CLIENT_PROBE_SSH_KEY")
    printf 'client_probe\t%s\n' "$off" >> "$OFFSETS_TSV"
    run_remote "$CLIENT_PROBE_HOST" "$CLIENT_PROBE_SSH_KEY" "chmod +x '$CLIENT_PROBE_REMOTE'; nohup '$CLIENT_PROBE_REMOTE' '$CLIENT_PROBE_INTERVAL_SECS' '$CLIENT_PROBE_TIMEOUT_SECS' '$CLIENT_PROBE_OUT_REMOTE' $CLIENT_PROBE_URLS >/dev/null 2>&1 & echo \$! > '$CLIENT_PROBE_PIDFILE'" >/dev/null 2>&1
    CLIENT_PROBE_RUNNING=1
    printf '%s\n' $CLIENT_PROBE_URLS > "$OFFSETS_TSV.urls"
    log "client probe started: $CLIENT_PROBE_HOST requests $CLIENT_PROBE_URLS every ${CLIENT_PROBE_INTERVAL_SECS}s (timeout ${CLIENT_PROBE_TIMEOUT_SECS}s)"
}

stop_client_probe() {
    [ "$CLIENT_PROBE_RUNNING" -eq 1 ] || return 0
    run_remote "$CLIENT_PROBE_HOST" "$CLIENT_PROBE_SSH_KEY" "kill \$(cat '$CLIENT_PROBE_PIDFILE' 2>/dev/null) 2>/dev/null; pkill -f '[c]lient_probe.sh' 2>/dev/null; true" >/dev/null 2>&1
    if [ -n "${1:-}" ]; then
        run_remote "$CLIENT_PROBE_HOST" "$CLIENT_PROBE_SSH_KEY" "cat '$CLIENT_PROBE_OUT_REMOTE' 2>/dev/null" > "$1/client_probe.csv" 2>/dev/null
        mv "$OFFSETS_TSV.urls" "$1/client_probe_urls.txt" 2>/dev/null
    fi
    run_remote "$CLIENT_PROBE_HOST" "$CLIENT_PROBE_SSH_KEY" "rm -f '$CLIENT_PROBE_REMOTE' '$CLIENT_PROBE_OUT_REMOTE' '$CLIENT_PROBE_PIDFILE'" >/dev/null 2>&1
    CLIENT_PROBE_RUNNING=0
    log "client probe stopped"
}

# --- Capture mode switching and rollback. The gateway side of this is
# benchmark_mode_switch.sh; every timestamp it records comes from the
# gateway's own clock. ---
SWITCHED=0
FIREWALL_SWITCHED=0
FIREWALL_IN_USE=""
ORIGINAL_MODE=""

# The helper, the sampler, and their output files live in a directory only
# root can enter, and never in /tmp, where another account on the gateway could
# swap a file between the copy and the run. The directory is checked each time.
ensure_remote_dir() {
    if ! $GW_SSH "umask 077; mkdir -p -m 700 '$REMOTE_DIR' && [ -d '$REMOTE_DIR' ] && [ ! -L '$REMOTE_DIR' ] && [ \"\$(stat -c %u '$REMOTE_DIR')\" = 0 ] && [ \"\$(stat -c %a '$REMOTE_DIR')\" = 700 ]" >/dev/null 2>&1; then
        log "ERROR: $REMOTE_DIR on the gateway is missing, not a real directory, or not a root owned 700 directory"
        exit 1
    fi
}

install_helper() {
    ensure_remote_dir
    if ! $GW_SCP "$HELPER_LOCAL" "$GATEWAY_HOST:$HELPER_REMOTE" >/dev/null 2>&1; then
        log "ERROR: could not copy $HELPER_LOCAL to the gateway"
        exit 1
    fi
    $GW_SSH "chmod +x $HELPER_REMOTE" >/dev/null 2>&1
}

verify_gateway() {
    # verify_gateway <expected-mode-or-empty> <out-file>
    $GW_SSH "$HELPER_REMOTE verify $STAGE1_UNIT $STAGE2_UNIT '$INGRESS_IFACE' '$1' $BLOCKLIST_SET $RATELIMIT_SET" > "$2" 2>&1
    if grep -q "result=fail" "$2"; then
        log "WARNING: gateway verification reported a failure, see $2"
    fi
}

switch_mode() {
    # switch_mode <mode> <run-number> <run-dir>
    local mode="$1" run="$2" dir="$3"
    local baseline="$BASELINE_DIR/flod_benchmark_${mode}_run${run}.json"
    if [ "$mode" = off ]; then
        log "Putting the gateway into the unprotected state (Stage 1 and Stage 2 stopped, enforcement emptied, forwarding kept)..."
        SWITCHED=1
        $GW_SSH "$HELPER_REMOTE unprotect $STAGE1_UNIT $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET $REMOTE_DIR/mode_switch.txt"
        $GW_SCP "$GATEWAY_HOST:$REMOTE_DIR/mode_switch.txt" "$dir/mode_switch.txt" >/dev/null 2>&1
        $GW_SSH "$HELPER_REMOTE verify-unprotected $STAGE1_UNIT $STAGE2_UNIT '$INGRESS_IFACE' $BLOCKLIST_SET $RATELIMIT_SET" > "$dir/mode_verify.txt" 2>&1
        if grep -q "result=fail" "$dir/mode_verify.txt"; then
            log "ERROR: the gateway is not in the unprotected state, see $dir/mode_verify.txt"
            exit 1
        fi
        log "Gateway unprotected: $(grep -E '^ip_forward=' "$dir/mode_switch.txt" | tr '
' ' ')"
        return
    fi
    log "Switching Stage 1 to the $mode backend (fresh baseline file $baseline)..."
    SWITCHED=1
    $GW_SSH "FLOD_EXTRA_IFACES='$EXTRA_INGRESS_IFACES' FLOD_EXTRA_EGRESS_IFACES='$EXTRA_EGRESS_IFACES' FLOD_VICTIM_IPS='$([ -n "$EXTRA_EGRESS_IFACES" ] && echo "$TARGET_IPS")' $HELPER_REMOTE switch $mode $baseline $STAGE1_UNIT $REMOTE_DIR/mode_switch.txt $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET"
    $GW_SCP "$GATEWAY_HOST:$REMOTE_DIR/mode_switch.txt" "$dir/mode_switch.txt" >/dev/null 2>&1
    verify_gateway "$mode" "$dir/mode_verify.txt"
    log "Switch to $mode: $(grep -E '^downtime_to_first_status_secs=' "$dir/mode_switch.txt" | tr '\n' ' ')"
}

do_rollback() {
    # do_rollback <out-prefix>
    local prefix="$1"
    log "Rolling Stage 1 back to the original configuration (mode: ${ORIGINAL_MODE:-unknown})..."
    $GW_SSH "$HELPER_REMOTE rollback $STAGE1_UNIT $REMOTE_DIR/rollback.txt '$ORIGINAL_MODE' '$BASELINE_DIR' $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET"
    $GW_SCP "$GATEWAY_HOST:$REMOTE_DIR/rollback.txt" "${prefix}_switch.txt" >/dev/null 2>&1
    verify_gateway "$ORIGINAL_MODE" "${prefix}_verify.txt"
    SWITCHED=0
    log "Rollback: $(grep -E '^(tuning_restore|downtime_to_first_status_secs)=' "${prefix}_switch.txt" | tr '\n' ' ')"
}

cleanup() {
    local rc=$?
    trap - EXIT INT TERM
    if [ "$SWITCHED" -eq 1 ]; then
        log "Interrupted: stopping generators and restoring the original capture mode"
        stop_normal >/dev/null 2>&1
        stop_flashcrowd >/dev/null 2>&1
        stop_attack >/dev/null 2>&1
        path_shift_remove
        [ -z "$LIMIT_STEPS_PPS" ] || stop_limit_generators >/dev/null 2>&1
        stop_latency_probe >/dev/null 2>&1
        stop_client_probe >/dev/null 2>&1
        stop_host_samplers >/dev/null 2>&1
        stop_system_sampling >/dev/null 2>&1
        stop_pcap "" >/dev/null 2>&1
        do_rollback "$SESSION_DIR/rollback_emergency"
        FIREWALL_SWITCHED=0
    fi
    if [ "$FIREWALL_SWITCHED" -eq 1 ]; then
        log "Restoring the gateway's firewall choice"
        $GW_SSH "$HELPER_REMOTE firewall-restore $STAGE2_UNIT" >/dev/null 2>&1
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# goto_phase <name> <normal 0|1> <flashcrowd 0|1> <attack 0|1>
# Starts or stops only what changed from the previous phase's active set,
# choosing a variant for every class that starts, then marks the phase
# boundary and records which variant of each active class the phase ran.
normal_on=0
flashcrowd_on=0
attack_on=0
VARIANTS_TSV=""
goto_phase() {
    local name="$1" want_normal="$2" want_flashcrowd="$3" want_attack="$4" v

    if [ "$want_normal" -eq 0 ] && [ "$normal_on" -eq 1 ]; then stop_normal; RUNNING_NORMAL=""; fi
    if [ "$want_flashcrowd" -eq 0 ] && [ "$flashcrowd_on" -eq 1 ]; then stop_flashcrowd; RUNNING_FLASHCROWD=""; fi
    if [ "$want_attack" -eq 0 ] && [ "$attack_on" -eq 1 ]; then stop_attack; RUNNING_ATTACK=""; fi

    if [ "$want_normal" -eq 1 ] && [ "$normal_on" -eq 0 ]; then
        v=$(next_variant NORMAL "$NORMAL_STARTS"); NORMAL_STARTS=$((NORMAL_STARTS + 1)); RUNNING_NORMAL="$v"
        log "Starting Normal traffic, variant '$v'"; start_class NORMAL "$v"
    fi
    if [ "$want_flashcrowd" -eq 1 ] && [ "$flashcrowd_on" -eq 0 ]; then
        v=$(next_variant FLASHCROWD "$FLASHCROWD_STARTS"); FLASHCROWD_STARTS=$((FLASHCROWD_STARTS + 1)); RUNNING_FLASHCROWD="$v"
        log "Starting Flash Crowd traffic, variant '$v'"; start_class FLASHCROWD "$v"
    fi
    if [ "$want_attack" -eq 1 ] && [ "$attack_on" -eq 0 ]; then
        v=$(next_variant ATTACK "$ATTACK_STARTS"); ATTACK_STARTS=$((ATTACK_STARTS + 1)); RUNNING_ATTACK="$v"
        log "Starting attack traffic, type '$v'"; start_class ATTACK "$v"
    fi

    normal_on="$want_normal"; flashcrowd_on="$want_flashcrowd"; attack_on="$want_attack"
    mark_phase "$name"
    if [ "$normal_on" -eq 1 ]; then printf '%s\tnormal\t%s\t%s\n' "$name" "$RUNNING_NORMAL" "$(variant_description NORMAL "$RUNNING_NORMAL")" >> "$VARIANTS_TSV"; fi
    if [ "$flashcrowd_on" -eq 1 ]; then printf '%s\tflashcrowd\t%s\t%s\n' "$name" "$RUNNING_FLASHCROWD" "$(variant_description FLASHCROWD "$RUNNING_FLASHCROWD")" >> "$VARIANTS_TSV"; fi
    if [ "$attack_on" -eq 1 ]; then printf '%s\tattack\t%s\t%s\n' "$name" "$RUNNING_ATTACK" "$(variant_description ATTACK "$RUNNING_ATTACK")" >> "$VARIANTS_TSV"; fi
}

stop_all_generators() {
    if [ "$normal_on" -eq 1 ]; then stop_normal; fi
    if [ "$flashcrowd_on" -eq 1 ]; then stop_flashcrowd; fi
    if [ "$attack_on" -eq 1 ]; then stop_attack; fi
    normal_on=0; flashcrowd_on=0; attack_on=0
    RUNNING_NORMAL=""; RUNNING_FLASHCROWD=""; RUNNING_ATTACK=""
}

# Repeats of Normal with per-source TTL diversity together with a Flash Crowd
# that has it too, each started from off, so a single lucky or unlucky phase
# cannot decide whether that traffic is called an attack (docs/known-gaps.md).
run_ttl_repeats() {
    local i
    for i in $(seq 1 "$TTL_REPEATS"); do
        log "--- TTL crowd repeat $i of $TTL_REPEATS ---"
        mark_phase "gap_ttlcrowd_$i"
        stop_all_generators
        $GW_SSH "$HELPER_REMOTE reset-enforcement $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET" >/dev/null 2>&1
        sleep "$TYPE_GAP_SECS"
        FORCE_NORMAL_VARIANT="baseline_ttl"; FORCE_FLASHCROWD_VARIANT="ttl"
        goto_phase "ttlcrowd_$i" 1 1 0
        log "Observing TTL diverse Normal and Flash Crowd for ${TTL_REPEAT_SECS}s..."
        sleep "$TTL_REPEAT_SECS"
        FORCE_NORMAL_VARIANT=""; FORCE_FLASHCROWD_VARIANT=""
    done
    stop_all_generators
}

# Network path shift: delay, jitter and loss applied to the generator hosts' own
# interfaces (never the gateway's capture interface, where tc breaks the
# sensor's packet counting). Normal with Flash Crowd, then an attack, each
# measured under the shift. The shaping is always removed afterwards.
path_shift_hosts() {
    local seen="" h k
    for class in NORMAL FLASHCROWD ATTACK; do
        h=$(get_var "${class}_HOST"); k=$(get_var "${class}_SSH_KEY")
        case " $seen " in *" $h "*) continue ;; esac
        seen="$seen $h"
        printf '%s %s\n' "$h" "$k"
    done
}

path_shift_apply() {
    local h k
    while read -r h k; do
        run_remote "$h" "$k" "tc qdisc replace dev $PATH_SHIFT_IFACE root netem $PATH_SHIFT_NETEM" \
            || { log "netem failed on $h"; return 1; }
        PATH_SHIFT_APPLIED=1
    done < <(path_shift_hosts)
}

path_shift_remove() {
    local h k
    [ "$PATH_SHIFT_APPLIED" -eq 1 ] || return 0
    while read -r h k; do
        run_remote "$h" "$k" "tc qdisc del dev $PATH_SHIFT_IFACE root 2>/dev/null; true" >/dev/null 2>&1
    done < <(path_shift_hosts)
    PATH_SHIFT_APPLIED=0
}

run_path_shift() {
    log "--- Network path shift: netem $PATH_SHIFT_NETEM on $PATH_SHIFT_IFACE of the generator hosts ---"
    mark_phase "gap_path_shift"
    stop_all_generators
    $GW_SSH "$HELPER_REMOTE reset-enforcement $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET" >/dev/null 2>&1
    sleep "$TYPE_GAP_SECS"
    if ! path_shift_apply; then path_shift_remove; return 0; fi
    goto_phase "pathshift_normal_flashcrowd" 1 1 0
    log "Observing Normal and Flash Crowd under the shift for ${PATH_SHIFT_SECS}s..."
    sleep "$PATH_SHIFT_SECS"
    goto_phase "pathshift_attacker" 0 0 1
    log "Observing the attack under the shift for ${PATH_SHIFT_SECS}s..."
    sleep "$PATH_SHIFT_SECS"
    stop_all_generators
    path_shift_remove
}

# One pair of phases per attack type, so every type is measured on every run
# regardless of where the rotation above happens to land: the attack alone,
# then with Normal traffic (where the spread of source addresses shows up in
# entropy). Between types all traffic stops, enforcement is emptied and
# Stage 2 restarts, so a block from one type cannot shorten the next.
run_attack_sweep() {
    local t
    for t in $(get_var ATTACK_SWEEP_VARIANTS "$(get_var ATTACK_VARIANTS)"); do
        log "--- Attack type sweep: $t ---"
        mark_phase "gap_$t"
        stop_all_generators
        $GW_SSH "$HELPER_REMOTE reset-enforcement $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET" >/dev/null 2>&1
        sleep "$TYPE_GAP_SECS"
        FORCE_ATTACK_VARIANT="$t"
        goto_phase "attacker_$t" 0 0 1
        log "Observing attack type $t alone for ${ATTACK_SWEEP_SECS}s..."
        sleep "$ATTACK_SWEEP_SECS"
        goto_phase "normal_attacker_$t" 1 0 1
        log "Observing attack type $t with Normal traffic for ${ATTACK_SWEEP_SECS}s..."
        sleep "$ATTACK_SWEEP_SECS"
        FORCE_ATTACK_VARIANT=""
    done
}

# One phase per legitimate traffic type the capture campaigns generate, so the
# benchmark covers the same scenarios: every Normal type alone (covnormal_<type>),
# and every Flash Crowd type alone (covcrowd_<type>) and with Normal traffic added
# (covmixed_<type>). Every verdict in these phases is a false positive. Between
# types all traffic stops, enforcement is emptied and Stage 2 restarts.
coverage_gap() {
    mark_phase "gap_$1"
    stop_all_generators
    $GW_SSH "$HELPER_REMOTE reset-enforcement $STAGE2_UNIT $BLOCKLIST_SET $RATELIMIT_SET" >/dev/null 2>&1
    sleep "$TYPE_GAP_SECS"
}

run_coverage_sweep() {
    local t
    for t in $(get_var NORMAL_COVERAGE_VARIANTS ""); do
        log "--- Coverage sweep, Normal type: $t ---"
        coverage_gap "covnormal_$t"
        FORCE_NORMAL_VARIANT="$t"
        goto_phase "covnormal_$t" 1 0 0
        log "Observing Normal type $t for ${COVERAGE_SECS}s..."
        sleep "$COVERAGE_SECS"
        FORCE_NORMAL_VARIANT=""
    done
    for t in $(get_var FLASHCROWD_COVERAGE_VARIANTS ""); do
        log "--- Coverage sweep, Flash Crowd type: $t ---"
        coverage_gap "covcrowd_$t"
        FORCE_FLASHCROWD_VARIANT="$t"
        goto_phase "covcrowd_$t" 0 1 0
        log "Observing Flash Crowd type $t alone for ${COVERAGE_SECS}s..."
        sleep "$COVERAGE_SECS"
        goto_phase "covmixed_$t" 1 1 0
        log "Observing Flash Crowd type $t with Normal traffic for ${COVERAGE_SECS}s..."
        sleep "$COVERAGE_SECS"
        FORCE_FLASHCROWD_VARIANT=""
    done
    stop_all_generators
}

# wait_for_warmup <journal since>: waits until Stage 1 reports a finished
# warm-up or a restored baseline since the given time. Sets WARM_OK and
# WARM_SECS.
WARM_OK=0
WARM_SECS=0
wait_for_warmup() {
    local since="$1" elapsed=0
    WARM_OK=0
    while [ "$elapsed" -lt "$WARMUP_TIMEOUT_SECS" ]; do
        sleep 10
        elapsed=$((elapsed + 10))
        if $GW_SSH "journalctl -u $STAGE1_UNIT --no-pager --since '$since' 2>/dev/null | grep -qE 'warm-up complete|restored baseline'"; then
            WARM_OK=1
            break
        fi
    done
    WARM_SECS="$elapsed"
}

# run_calibration <mode> <run-dir>: runs scripts/calibrate.py on the gateway
# under this run's Normal traffic, as part of the warm-up stage and before any
# measured phase. calibrate.py only measures here. It is never allowed to write
# tuning.env itself, because it would replace the whole file and drop the
# capture mode and baseline path this run depends on, so with CALIBRATE=apply
# the helper adds the derived floors to the existing tuning line, restarts the
# sensor under timing, and the run waits for the baseline again. Everything is
# written to calibration.txt, calibration.log and calibration_apply.txt.
CALIBRATE_LOCAL="$(dirname "$0")/calibrate.py"
CALIBRATE_REMOTE="$REMOTE_DIR/calibrate.py"
# CALIBRATE=fixed applies the one set of floors in CALIBRATE_FIXED_FLAGS to every
# backend run and measures nothing, so a comparison between backends (or between
# sessions) runs every backend on identical floors.
run_fixed_floors() {
    local mode="$1" dir="$2" apply_since status="failed" rewarm_ok=0 rewarm_secs=0
    log "Applying the shared floors ($CALIBRATE_FIXED_FLAGS) without calibrating..."
    $GW_SSH "$HELPER_REMOTE apply-floors '$CALIBRATE_FIXED_FLAGS' $STAGE1_UNIT $REMOTE_DIR/calibration_apply.txt $mode" >/dev/null 2>&1
    $GW_SCP "$GATEWAY_HOST:$REMOTE_DIR/calibration_apply.txt" "$dir/calibration_apply.txt" >/dev/null 2>&1
    apply_since=$(sed -n 's/^t_started=//p' "$dir/calibration_apply.txt")
    if [ -n "$apply_since" ]; then
        wait_for_warmup "@${apply_since%.*}"
        rewarm_ok="$WARM_OK"; rewarm_secs="$WARM_SECS"
        status="applied"
    else
        log "WARNING: the helper did not report the floors restart"
    fi
    {
        echo "mode=$CALIBRATE"
        echo "status=$status"
        echo "recommended_flags=$CALIBRATE_FIXED_FLAGS"
        echo "rewarm_ok=$rewarm_ok"
        echo "rewarm_secs=$rewarm_secs"
    } > "$dir/calibration.txt"
    log "Shared floors $status"
}

run_calibration() {
    local mode="$1" dir="$2" status="failed" rc=0 started ended flags="" apply_since rewarm_ok=0 rewarm_secs=0 two_pass=0 verify_rc="" applies=0
    if [ "$CALIBRATE" = fixed ]; then
        run_fixed_floors "$mode" "$dir"
        return
    fi
    log "Calibrating the sigma floors under this run's Normal traffic ($CALIBRATE, $CALIBRATE_WINDOWS windows per target, up to $CALIBRATE_TIMEOUT_MINS minutes)..."
    if ! $GW_SCP "$CALIBRATE_LOCAL" "$GATEWAY_HOST:$CALIBRATE_REMOTE" >/dev/null 2>&1; then
        log "WARNING: could not copy calibrate.py to the gateway, skipping calibration"
        printf 'mode=%s\nstatus=skipped\nreason=copy failed\n' "$CALIBRATE" > "$dir/calibration.txt"
        return
    fi
    started=$(date +%s)
    local strict_flag="--strict"
    [ "$CALIBRATE_ACCEPT_FLAGGED" = 1 ] && strict_flag="--accept-flagged"
    $GW_SSH "python3 $CALIBRATE_REMOTE --windows $CALIBRATE_WINDOWS --timeout $CALIBRATE_TIMEOUT_MINS --partial --auto-debug $strict_flag" > "$dir/calibration.log" 2>&1
    rc=$?
    if [ "$rc" -eq 3 ] && [ "$CALIBRATE" = apply ]; then
        two_pass=1
        log "The first sample was heavily flagged (the baseline was still young). Applying the floors derived from its clean windows, then measuring again to verify."
    elif [ "$rc" -eq 3 ]; then
        log "WARNING: calibration refused: a target spent too much of the sample flagged, so its floors would be biased (see calibration.log). Set CALIBRATE_ACCEPT_FLAGGED=1 to apply anyway."
    fi
    ended=$(date +%s)
    flags=$(tr '\r' '\n' < "$dir/calibration.log" | sed -n '/^Recommended, covering every target:/{n;s/^ *//;p;q}')
    if { [ "$rc" -eq 0 ] || [ "$two_pass" = 1 ]; } && [[ "$flags" =~ $FLOORS_LINE_RE ]]; then
        status="measured"
        if [ "$CALIBRATE" = apply ]; then
            $GW_SSH "$HELPER_REMOTE apply-floors '$flags' $STAGE1_UNIT $REMOTE_DIR/calibration_apply.txt $mode" >/dev/null 2>&1
            $GW_SCP "$GATEWAY_HOST:$REMOTE_DIR/calibration_apply.txt" "$dir/calibration_apply.txt" >/dev/null 2>&1
            apply_since=$(sed -n 's/^t_started=//p' "$dir/calibration_apply.txt")
            if [ -n "$apply_since" ]; then
                log "Floors applied ($flags). Waiting for the baseline after the restart..."
                wait_for_warmup "@${apply_since%.*}"
                rewarm_ok="$WARM_OK"; rewarm_secs="$WARM_SECS"
                status="applied"
                if [ "$two_pass" = 1 ]; then
                    # A young baseline flags more than a settled one, so the
                    # floors converge over a few passes. Apply the newly
                    # recommended floors and measure again, at most
                    # CALIBRATE_MAX_APPLIES times in all.
                    applies=1
                    while :; do
                        $GW_SSH "python3 $CALIBRATE_REMOTE --windows $CALIBRATE_WINDOWS --timeout $CALIBRATE_TIMEOUT_MINS --partial --auto-debug --strict" > "$dir/calibration_verify.log" 2>&1
                        verify_rc=$?
                        [ "$verify_rc" -ne 3 ] && break
                        flags=$(tr '\r' '\n' < "$dir/calibration_verify.log" | sed -n '/^Recommended, covering every target:/{n;s/^ *//;p;q}')
                        if [ "$applies" -ge "$CALIBRATE_MAX_APPLIES" ] || ! [[ "$flags" =~ $FLOORS_LINE_RE ]]; then
                            break
                        fi
                        applies=$((applies + 1))
                        log "A target is still flagged too often. Applying the floors from this pass ($flags), apply $applies of $CALIBRATE_MAX_APPLIES."
                        $GW_SSH "$HELPER_REMOTE apply-floors '$flags' $STAGE1_UNIT $REMOTE_DIR/calibration_apply.txt $mode" >/dev/null 2>&1
                        $GW_SCP "$GATEWAY_HOST:$REMOTE_DIR/calibration_apply.txt" "$dir/calibration_apply.txt" >/dev/null 2>&1
                        apply_since=$(sed -n 's/^t_started=//p' "$dir/calibration_apply.txt")
                        [ -n "$apply_since" ] || break
                        wait_for_warmup "@${apply_since%.*}"
                        rewarm_ok="$WARM_OK"; rewarm_secs=$((rewarm_secs + WARM_SECS))
                    done
                    if [ "$verify_rc" -eq 0 ]; then
                        log "Verification passed after $applies apply(s): no target spent more than the allowed share of the new sample flagged."
                    else
                        log "WARNING: verification exit $verify_rc after $applies apply(s): a target is still flagged too often on the new floors (see calibration_verify.log). The run continues with them."
                    fi
                fi
            else
                log "WARNING: the helper did not report the floors restart, treating calibration as failed"
                status="failed"
            fi
        fi
    else
        log "WARNING: calibration did not produce usable floors (exit $rc), the run continues with the floors already in force"
        flags=""
    fi
    {
        echo "mode=$CALIBRATE"
        echo "status=$status"
        echo "exit_code=$rc"
        echo "windows_requested=$CALIBRATE_WINDOWS"
        echo "timeout_mins=$CALIBRATE_TIMEOUT_MINS"
        echo "duration_secs=$((ended - started))"
        echo "recommended_flags=$flags"
        echo "rewarm_ok=$rewarm_ok"
        echo "rewarm_secs=$rewarm_secs"
        echo "two_pass=$two_pass"
        echo "verify_exit_code=$verify_rc"
        echo "applies=$applies"
    } > "$dir/calibration.txt"
    log "Calibration $status in $((ended - started))s"
}

# run_session <mode> <run-number> <run-dir>: the seven phase set against
# whichever backend Stage 1 is currently running.
run_session() {
    local mode="$1" run="$2" dir="$3"
    PHASES_FILE="$dir/phase_boundaries.tsv"
    FIREWALL_TSV="$dir/firewall_counters.tsv"
    : > "$PHASES_FILE"
    : > "$FIREWALL_TSV"
    VARIANTS_TSV="$dir/traffic_variants.tsv"
    : > "$VARIANTS_TSV"
    LIMITS_TSV="$dir/limits.tsv"
    : > "$LIMITS_TSV"
    normal_on=0; flashcrowd_on=0; attack_on=0
    NORMAL_STARTS=0; FLASHCROWD_STARTS=0; ATTACK_STARTS=0
    RUNNING_NORMAL=""; RUNNING_FLASHCROWD=""; RUNNING_ATTACK=""
    FORCE_ATTACK_VARIANT=""
    RUN_INDEX="$run"

    log "=== FLOD live benchmark: $mode backend, run $run ==="
    log "Targets: $TARGET_IPS"
    mark_phase "session_start"
    start_system_sampling
    start_pcap "$mode" "$run"
    start_host_samplers "$dir"
    start_client_probe
    start_latency_probe

    log "--- Warm-up stage: Normal traffic, warm-up, and calibration ---"
    goto_phase "warmup" 1 0 0

    local warmup_start warmed elapsed
    if [ "$mode" = off ]; then
        log "Unprotected run: no sensor to warm up, settling for ${UNPROTECTED_SETTLE_SECS}s under Normal traffic"
        sleep "$UNPROTECTED_SETTLE_SECS"
        warmed=0; elapsed="$UNPROTECTED_SETTLE_SECS"
    else
        log "Waiting for warm-up (up to ${WARMUP_TIMEOUT_SECS}s)..."
        warmup_start=$(awk -F'\t' '$1=="warmup"{print $2}' "$PHASES_FILE")
        warmup_start="${warmup_start%.*}"
        wait_for_warmup "$warmup_start"
        warmed="$WARM_OK"; elapsed="$WARM_SECS"
        if [ "$warmed" -eq 1 ]; then
            log "warm-up complete after ~${elapsed}s"
        else
            log "WARNING: no warm-up completion seen after ${WARMUP_TIMEOUT_SECS}s, proceeding anyway"
        fi
        if [ "$CALIBRATE" != off ]; then
            run_calibration "$mode" "$dir"
        fi
    fi
    {
        echo "mode=$mode"
        echo "run=$run"
        echo "warmed=$warmed"
        echo "warmup_secs=$elapsed"
        echo "targets=$TARGET_IPS"
        echo "ingress_iface=$INGRESS_IFACE"
        echo "extra_ingress_ifaces=$EXTRA_INGRESS_IFACES"
        echo "extra_egress_ifaces=$EXTRA_EGRESS_IFACES"
        echo "egress_iface=$EGRESS_IFACE"
        echo "original_mode=$ORIGINAL_MODE"
        echo "firewall_backends=$FIREWALL_IN_USE"
        echo "attack_sources=$ATTACK_SOURCES"
        echo "normal_sources=$NORMAL_SOURCES"
        echo "flashcrowd_sources=$FLASHCROWD_SOURCES"
        echo "normal_variants=$(get_var NORMAL_VARIANTS default)"
        echo "flashcrowd_variants=$(get_var FLASHCROWD_VARIANTS default)"
        echo "attack_variants=$(get_var ATTACK_VARIANTS default)"
        echo "attack_sweep_secs=$ATTACK_SWEEP_SECS"
        echo "coverage_secs=$COVERAGE_SECS"
        echo "ttl_repeats=$TTL_REPEATS"
        echo "path_shift_secs=$PATH_SHIFT_SECS"
        echo "path_shift_netem=$PATH_SHIFT_NETEM"
        echo "calibrate=$CALIBRATE"
        echo "probe_target=$LATENCY_PROBE_TARGET"
        echo "probe_clock_offset_secs=$PROBE_CLOCK_OFFSET"
        echo "protected=$([ "$mode" = off ] && echo 0 || echo 1)"
        echo "host_samplers=${HOSTS_RUNNING# }"
        echo "client_probe_urls=$CLIENT_PROBE_URLS"
        echo "limit_steps_pps=$LIMIT_STEPS_PPS"
        echo "limit_profiles=$([ -n "$LIMIT_STEPS_PPS" ] && echo "$LIMIT_PROFILES")"
    } > "$dir/run_info.txt"

    log "--- Phase 1: Normal ---"
    goto_phase "normal" 1 0 0
    log "Observing Normal for ${NORMAL_SECS}s..."
    sleep "$NORMAL_SECS"

    log "--- Phase 2: Flash Crowd ---"
    goto_phase "flash_crowd" 0 1 0
    log "Observing Flash Crowd for ${FLASHCROWD_SECS}s..."
    sleep "$FLASHCROWD_SECS"

    log "--- Phase 3: Attacker ---"
    goto_phase "attacker" 0 0 1
    log "Observing Attacker for ${ATTACK_SECS}s..."
    sleep "$ATTACK_SECS"

    log "--- Phase 4: Normal + Flash Crowd ---"
    goto_phase "normal_flashcrowd" 1 1 0
    log "Observing Normal + Flash Crowd for ${PAIR_SECS}s..."
    sleep "$PAIR_SECS"

    log "--- Phase 5: Normal + Attacker ---"
    goto_phase "normal_attacker" 1 0 1
    log "Observing Normal + Attacker for ${PAIR_SECS}s..."
    sleep "$PAIR_SECS"

    log "--- Phase 6: Flash Crowd + Attacker ---"
    goto_phase "flashcrowd_attacker" 0 1 1
    log "Observing Flash Crowd + Attacker for ${PAIR_SECS}s..."
    sleep "$PAIR_SECS"

    log "--- Phase 7: All three ---"
    goto_phase "all_three" 1 1 1
    log "Observing all three for ${ALL_THREE_SECS}s..."
    sleep "$ALL_THREE_SECS"

    if [ "$ATTACK_SWEEP_SECS" -gt 0 ] && [ -n "$(get_var ATTACK_SWEEP_VARIANTS "$(get_var ATTACK_VARIANTS)")" ]; then
        run_attack_sweep
    fi

    if [ "$COVERAGE_SECS" -gt 0 ]; then
        run_coverage_sweep
    fi

    if [ "$TTL_REPEATS" -gt 0 ]; then
        run_ttl_repeats
    fi

    if [ "$PATH_SHIFT_SECS" -gt 0 ]; then
        run_path_shift
    fi

    run_limit_ladder

    log "--- Stopping all traffic ---"
    stop_all_generators
    stop_latency_probe "$dir"
    stop_client_probe "$dir"
    stop_host_samplers "$dir"
    stop_system_sampling
    mark_phase "session_end"
    stop_pcap "$dir"

    local session_start
    session_start=$(awk -F'\t' '$1=="session_start"{print $2}' "$PHASES_FILE")
    session_start="${session_start%.*}"

    log "--- Capturing logs and firewall state ---"
    $GW_SSH "journalctl -u $STAGE1_UNIT --no-pager -o short-precise --since '$session_start'" > "$dir/stage1.log" 2>&1
    $GW_SSH "journalctl -u $STAGE2_UNIT --no-pager -o short-precise --since '$session_start'" > "$dir/stage2.log" 2>&1
    $GW_SSH "ipset list $BLOCKLIST_SET; echo; ipset list $RATELIMIT_SET; echo; /opt/flod/stage2/venv/bin/python /opt/flod/stage2/firewall_cli.py status; echo; nft list table inet flod 2>/dev/null" > "$dir/firewall.log" 2>&1
    local start_epoch
    start_epoch=$(date -d "$session_start" +%s 2>/dev/null || echo 0)
    $GW_SSH "awk -F, -v s=$start_epoch 'NR==1 || \$12+0>=s' /var/lib/flod/anomalous_capture.csv 2>/dev/null" > "$dir/anomalous_rows.csv" 2>&1
    $GW_SSH "cat $SAMPLER_OUT_REMOTE 2>/dev/null" > "$dir/system_samples.csv" 2>&1
    $GW_SSH "getconf CLK_TCK" > "$dir/clk_tck.txt" 2>&1
    $GW_SSH "rm -f $SAMPLER_REMOTE $SAMPLER_OUT_REMOTE $SAMPLER_PIDFILE $SAMPLER_LOG_REMOTE $CALIBRATE_REMOTE $REMOTE_DIR/calibration_apply.txt" >/dev/null 2>&1
    log "=== $mode run $run complete. Logs in $dir ==="
}

# --- Main ---
log "=== FLOD live benchmark starting: backends '$CAPTURE_MODES', $RUNS_PER_MODE run(s) each ==="
install_helper
check_no_other_run
check_egress_interface
check_idle_ingress
check_attack_sources
verify_gateway "" "$SESSION_DIR/original_state.txt"
ORIGINAL_MODE=$(sed -n 's/^check=capture_mode result=info detail=//p' "$SESSION_DIR/original_state.txt")
[ "$ORIGINAL_MODE" = "unknown" ] && ORIGINAL_MODE=""
log "Gateway is running the '${ORIGINAL_MODE:-unknown}' backend before the benchmark"
if [ -n "$FIREWALL_SELECTION" ]; then
    log "Selecting the firewall backends: $FIREWALL_SELECTION"
    fw_out=$($GW_SSH "$HELPER_REMOTE firewall-select $STAGE2_UNIT '$FIREWALL_SELECTION'") \
        || { log "ERROR: the firewall backends could not be selected"; exit 1; }
    FIREWALL_SWITCHED=1
    FIREWALL_IN_USE=$(printf '%s\n' "$fw_out" | sed -n 's/^firewall_in_use=//p' | tail -1)
    log "Enforcing through: ${FIREWALL_IN_USE:-unknown}"
fi

for mode in $CAPTURE_MODES; do
    run=1
    while [ "$run" -le "$RUNS_PER_MODE" ]; do
        run_dir="$SESSION_DIR/${mode/off/unprotected}_run${run}"
        mkdir -p "$run_dir"
        switch_mode "$mode" "$run" "$run_dir"
        run_session "$mode" "$run" "$run_dir"
        run=$((run + 1))
    done
done

do_rollback "$SESSION_DIR/rollback"
FIREWALL_SWITCHED=0

log "=== Session complete. Results in $SESSION_DIR ==="
log "Running analysis..."
python3 "$(dirname "$0")/analyze_live_benchmark.py" "$SESSION_DIR" | tee "$SESSION_DIR/report.txt"
log "Running the victim and client metrics analysis..."
python3 "$(dirname "$0")/analyze_victim_metrics.py" "$SESSION_DIR" | tee "$SESSION_DIR/victim_report.txt"
log "Writing the PDF report..."
REPORT_PY="${BENCHMARK_REPORT_PYTHON:-}"
if [ -z "$REPORT_PY" ]; then
    REPORT_PY=python3
    [ -x "$(dirname "$0")/../stage2/venv/bin/python" ] && REPORT_PY="$(dirname "$0")/../stage2/venv/bin/python"
fi
"$REPORT_PY" "$(dirname "$0")/make_benchmark_report.py" "$SESSION_DIR" \
    || log "WARNING: the PDF report was not written (the benchmark itself finished)"
