#!/usr/bin/env bash
# =============================================================================
# update.sh: Stage 1 & 2 Update Script
# =============================================================================
#
# Updates an existing Stage 1 & 2 installation to the latest code in the project
# directory. Does NOT download anything from the internet (except optionally
# updating the Rust toolchain itself).
#
# What this script does:
#   1. Stops the running ddos-stage1 & ddos-stage2 systemd services (if active).
#   2. Optionally updates the Rust toolchain to the latest stable release.
#   3. Rebuilds Stage 1 in release mode.
#   4. Updates Stage 2 Python dependencies inside virtual environment.
#   5. Replaces the installed binary atomically (no downtime window on the fs).
#   6. Reapplies CAP_NET_RAW capability to the new binary.
#   7. Restarts the systemd services.
#
# Usage:
#   sudo bash scripts/update.sh [--no-toolchain-update] [--no-service-restart]
#
# Options:
#   --no-toolchain-update   Skip `rustup update` (use existing compiler)
#   --no-service-restart    Do not restart the systemd service after update
#   --auto-label-interval <DURATION> Systemd time span for confidence gated auto-labeling
#                            job (default: 1h, e.g. 30m, 2h, 1d)
#   --training-csv <PATH>    CSV to retrain all three models
#                            against periodically. No default: there is no safe
#                            universal path, so the retrain timer is only
#                            installed when this is given.
#   --retrain-interval <DURATION> Systemd time span between retraining runs
#                            (default: 7d, e.g. 1d, 3d, 2w). Only takes effect
#                            when --training-csv is given.
#   --tuning-tag <NAME>      Label for the detection tuning in use (letters,
#                            digits, . _ -). Recorded in the training merge
#                            ledger. A tag written by scripts/calibrate.py
#                            takes precedence.
# =============================================================================

set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()    { echo -e "${CYAN}[INFO]${NC}  $*"; }
success() { echo -e "${GREEN}[OK]${NC}    $*"; }
warn()    { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error()   { echo -e "${RED}[ERROR]${NC} $*" >&2; exit 1; }

# ── Defaults ──────────────────────────────────────────────────────────────────
UPDATE_TOOLCHAIN=true
RESTART_SERVICE=true
# Systemd time span for the confidence gated auto-labeling job timer.
AUTO_LABEL_INTERVAL="1h"
# CSV to retrain all three models against. No default: the
# right training data location varies per deployment, so the retrain timer is
# only generated when this is explicitly given, never guessed.
TRAINING_CSV=""
TUNING_TAG=""
# Systemd time span for the periodic retrain job timer. Only used when
# TRAINING_CSV is given.
RETRAIN_INTERVAL="7d"
BINARY_NAME="ddos_stage1"
INSTALL_DIR="/usr/local/bin"
SERVICE_NAME="ddos-stage1"
SERVICE2_NAME="ddos-stage2"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")/stage1"
STAGE2_DIR="$(dirname "$SCRIPT_DIR")/stage2"
BPF_OBJECT_DIR="/usr/local/lib/ddos_stage1"
SERVICE_DIR="/etc/systemd/system"
# Same root-owned locations install.sh installs into, see its own comment
# on why: Stage 2 runs as root and must not execute code, or load a model,
# from a directory the operator's own login account can still write to.
STAGE2_INSTALL_DIR="/opt/flod/stage2"
STAGE2_STATE_DIR="/var/lib/flod"

# ── Parse arguments ───────────────────────────────────────────────────────────
while [[ $# -gt 0 ]]; do
    case "$1" in
        --no-toolchain-update) UPDATE_TOOLCHAIN=false; shift ;;
        --no-service-restart)  RESTART_SERVICE=false; shift ;;
        --auto-label-interval) AUTO_LABEL_INTERVAL="$2"; shift 2 ;;
        --training-csv)        TRAINING_CSV="$2"; shift 2 ;;
        --tuning-tag)          TUNING_TAG="$2"; shift 2 ;;
        --retrain-interval)    RETRAIN_INTERVAL="$2"; shift 2 ;;
        --help|-h)
            # The header comment block (through the closing ===== line) is
            # now 34 lines after --training-csv/--retrain-interval were
            # added; 30 cut off mid-description before --retrain-interval.
            # A little headroom above the exact count, not the bare minimum.
            grep '^#' "$0" | head -42 | sed 's/^# \?//'
            exit 0 ;;
        *) error "Unknown argument: $1" ;;
    esac
done

# ── Validate arguments ────────────────────────────────────────────────────────
if ! [[ "$AUTO_LABEL_INTERVAL" =~ ^[0-9]+(s|m|min|h|hr|d|w)$ ]]; then
    error "--auto-label-interval must look like a systemd time span, e.g. 30m, 1h, 6h. Got: '$AUTO_LABEL_INTERVAL'."
fi
if ! [[ "$RETRAIN_INTERVAL" =~ ^[0-9]+(s|m|min|h|hr|d|w)$ ]]; then
    error "--retrain-interval must look like a systemd time span, e.g. 1d, 3d, 2w. Got: '$RETRAIN_INTERVAL'."
fi
if [[ -n "$TUNING_TAG" ]] && ! [[ "$TUNING_TAG" =~ ^[A-Za-z0-9_.-]{1,40}$ ]]; then
    error "--tuning-tag may only contain letters, digits and _ . - (up to 40 characters). Got: '$TUNING_TAG'."
fi
if [[ -n "$TRAINING_CSV" ]]; then
    [[ -f "$TRAINING_CSV" ]] || error "No file at '$TRAINING_CSV' (--training-csv)."
    # Resolved to an absolute path now, before it is baked into the retrain
    # unit's ExecStart below: that unit runs under systemd, at an arbitrary
    # future time, from $STAGE2_INSTALL_DIR, not from wherever this script
    # was invoked, so a relative path here would silently stop resolving to
    # the file the operator meant. Same fix as scripts/train.sh's CSV_PATH.
    TRAINING_CSV="$(cd "$(dirname "$TRAINING_CSV")" && pwd)/$(basename "$TRAINING_CSV")"
    # The path is written into root run systemd units (an Environment line and
    # a bash -c command), so it may hold only characters that mean nothing to
    # systemd or the shell.
    if ! [[ "$TRAINING_CSV" =~ ^/[A-Za-z0-9_./+@=,:-]+$ ]]; then
        error "--training-csv may only contain letters, digits and _ . / + @ = , : - (it is written into a root run systemd unit). Got: '$TRAINING_CSV'."
    fi
fi

# The tests set this to stop after the argument checks, so they never change a
# host even when run as root.
if [[ "${FLOD_ARGS_CHECK_ONLY:-}" == 1 ]]; then
    exit 0
fi

# ── Root check ────────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root. Try: sudo bash $0"
fi

echo ""
info "═══════════════════════════════════════════════════════"
info "  FLOD System | Stage 1 and 2 Updater       "
info "═══════════════════════════════════════════════════════"
echo ""

# =============================================================================
# Free space check
# =============================================================================
# A full disk stops the build and the venv install halfway and leaves the
# services unable to start, so this refuses to begin before anything is stopped.
# The default is a starting point, not a measured minimum.
MIN_FREE_MB="${FLOD_UPDATE_MIN_FREE_MB:-1500}"
for check_dir in "$PROJECT_DIR" "$STAGE2_STATE_DIR"; do
    [[ -d "$check_dir" ]] || continue
    free_mb="$(df -Pm "$check_dir" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [[ -n "$free_mb" && "$free_mb" -lt "$MIN_FREE_MB" ]]; then
        error "Only ${free_mb} MB free on the filesystem holding $check_dir (need $MIN_FREE_MB MB). Free some space, or set FLOD_UPDATE_MIN_FREE_MB lower."
    fi
done

# =============================================================================
# Stop the running services (if systemd is available and services exist)
# =============================================================================
SERVICE1_WAS_ACTIVE=false
SERVICE2_WAS_ACTIVE=false

if command -v systemctl &>/dev/null; then
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        info "Stopping $SERVICE_NAME service before update..."
        systemctl stop "$SERVICE_NAME"
        SERVICE1_WAS_ACTIVE=true
        success "$SERVICE_NAME stopped."
    fi
    if systemctl is-active --quiet "$SERVICE2_NAME" 2>/dev/null; then
        info "Stopping $SERVICE2_NAME service before update..."
        systemctl stop "$SERVICE2_NAME"
        SERVICE2_WAS_ACTIVE=true
        success "$SERVICE2_NAME stopped."
    fi
else
    warn "systemctl not found; skipping service stop."
fi

# Both services are started again at the end of every update, including one
# that was already stopped when the update began, so an update never needs a
# manual start. Only units that are installed count.
if command -v systemctl &>/dev/null; then
    systemctl cat "$SERVICE_NAME" &>/dev/null && SERVICE1_WAS_ACTIVE=true
    systemctl cat "$SERVICE2_NAME" &>/dev/null && SERVICE2_WAS_ACTIVE=true
fi

# A failure after the stop would leave the gateway unprotected, so bring back
# whatever was running. The installed files may be the old ones; the point is
# that enforcement keeps running until the failure is fixed.
restart_on_failure() {
    local status=$?
    trap - EXIT
    if [[ $status -ne 0 ]] && command -v systemctl &>/dev/null; then
        warn "Update failed (exit $status). Restarting the services that were running."
        $SERVICE2_WAS_ACTIVE && systemctl start "$SERVICE2_NAME" 2>/dev/null || true
        $SERVICE1_WAS_ACTIVE && systemctl start "$SERVICE_NAME" 2>/dev/null || true
    fi
    exit "$status"
}
trap restart_on_failure EXIT

# =============================================================================
# Rebuild Stage 1 and, if the kernel backend is already deployed, its eBPF
# object
# =============================================================================
# Compiling means running cargo against this checkout: build.rs and proc
# macros in any dependency run arbitrary code as whoever invokes cargo, same
# as rustup and the eBPF build. Done as the account that ran git clone, never
# as root, matching install.sh; see scripts/build-stage1.sh for why. This
# script itself never sources lib-toolchain.sh or touches cargo directly.
info "Rebuilding Stage 1..."

if [[ ! -d "$PROJECT_DIR" ]]; then
    error "Stage 1 source directory not found at: $PROJECT_DIR"
fi

BUILD_ARGS=()
if $UPDATE_TOOLCHAIN; then
    BUILD_ARGS+=(--update-toolchain)
else
    info "Toolchain update skipped (--no-toolchain-update)."
fi
# Only rebuilding the eBPF object when one is already installed matches this
# script's original behaviour: a deployment on the libpcap backend has no
# toolchain and should not start needing one at update time.
if [[ -f "$BPF_OBJECT_DIR/ddos-stage1.o" ]]; then
    BUILD_ARGS+=(--with-ebpf)
else
    BUILD_ARGS+=(--no-ebpf)
fi

if [[ -n "${SUDO_USER:-}" ]] && id -u "$SUDO_USER" &>/dev/null; then
    # An install from before this script stopped building as root can have
    # left root-owned files inside the checkout, most visibly the compiled
    # eBPF object under stage1/src/bpf: the unprivileged build below cannot
    # even remove or overwrite those, since deleting a file needs write
    # access to its directory, not just the file. Reclaiming the checkout
    # for the invoking account first is a one-time fix on such a system; on
    # one that was always built this way, every path here is already that
    # account's own, so this is a fast no-op.
    chown -R "$SUDO_USER":"$(id -gn "$SUDO_USER")" \
        "$PROJECT_DIR" "$(dirname "$SCRIPT_DIR")/stage1-ebpf" 2>/dev/null || true
    sudo -u "$SUDO_USER" -H bash "$SCRIPT_DIR/build-stage1.sh" "${BUILD_ARGS[@]}"
else
    warn "No non-root account to build as: this script was not invoked with"
    warn "sudo from a normal login. Building as root instead, which trusts"
    warn "this checkout's build scripts and every dependency's build code."
    warn "Prefer 'sudo bash scripts/update.sh' from a normal account."
    bash "$SCRIPT_DIR/build-stage1.sh" "${BUILD_ARGS[@]}"
fi

BINARY_PATH="$PROJECT_DIR/target/release/$BINARY_NAME"
[[ -f "$BINARY_PATH" ]] || error "Stage 1 build did not produce $BINARY_PATH."
success "Build complete: $BINARY_PATH"

# =============================================================================
# Update Stage 2: re-copy the code, rebuild the venv, all in the root-owned
# runtime location, never in place in the checkout. Mirrors the equivalent
# section of install.sh; an update has to move an existing checkout-rooted
# install (from before this split existed) onto the new layout too, not
# only refresh one that is already there.
# =============================================================================
if [[ -d "$STAGE2_DIR" ]]; then
    info "Updating Stage 2 in $STAGE2_INSTALL_DIR..."

    install -d -o root -g root -m 755 "$STAGE2_INSTALL_DIR"
    for f in "$STAGE2_DIR"/*.py "$STAGE2_DIR/requirements.txt"; do
        [[ -f "$f" && ! -L "$f" ]] || continue
        install -o root -g root -m 644 "$f" "$STAGE2_INSTALL_DIR/$(basename "$f")"
    done
    # version.json is the project's single source of truth for the release
    # version; config.py checks beside itself first, which is here.
    install -o root -g root -m 644 "$(dirname "$STAGE2_DIR")/version.json" "$STAGE2_INSTALL_DIR/version.json"
    if [[ -d "$STAGE2_DIR/static" ]]; then
        install -d -o root -g root -m 755 "$STAGE2_INSTALL_DIR/static"
        while IFS= read -r -d '' f; do
            rel="${f#"$STAGE2_DIR"/static/}"
            install -D -o root -g root -m 644 "$f" "$STAGE2_INSTALL_DIR/static/$rel"
        done < <(find "$STAGE2_DIR/static" -type f -print0)
    fi
    success "Stage 2 source refreshed in $STAGE2_INSTALL_DIR."

    if ! "$STAGE2_INSTALL_DIR/venv/bin/python" -c "import sys" &>/dev/null; then
        warn "Virtual environment is missing, broken, or moved. Re-creating..."
        python3 -m venv --clear "$STAGE2_INSTALL_DIR/venv"
        chown -R root:root "$STAGE2_INSTALL_DIR/venv"
    fi

    # Neither pip call is allowed to abort the script: under set -euo
    # pipefail a failure here (most commonly no internet access, hit for
    # real on an isolated lab gateway) used to exit before Stage 1's own
    # binary install and service restart below ever ran, leaving both
    # services stopped with the old binary still in place and no warning
    # that the update never actually finished.
    if ! "$STAGE2_INSTALL_DIR/venv/bin/pip" install --upgrade pip; then
        warn "pip self-upgrade failed (no internet access?). Continuing with the existing pip."
    fi
    if ! "$STAGE2_INSTALL_DIR/venv/bin/pip" install -r "$STAGE2_INSTALL_DIR/requirements.txt"; then
        warn "Stage 2 Python dependency install failed (no internet access?)."
        warn "Stage 2's existing venv is left as-is; if a requirement actually"
        warn "changed, Stage 2 may fail to start. Stage 1's rebuild, binary"
        warn "install and service restart below continue regardless."
    fi

    # WeasyPrint has no Python-level dependency for this, it dlopen()s
    # Pango at runtime, so pip install succeeding is not enough: an
    # existing install upgrading past the version that introduced the
    # PDF report needs this system package once, by hand. Caught here
    # rather than left to surface as a crash loop after this script exits.
    if ! "$STAGE2_INSTALL_DIR/venv/bin/python" -c "from weasyprint import HTML" &>/dev/null; then
        warn "WeasyPrint cannot load Pango. Install your distribution's"
        warn "'pango' (dnf/yum/apk) or 'libpango-1.0-0' (apt) package,"
        warn "then re-run this script or restart ddos-stage2 by hand."
    fi

    # State migration: a pre-existing checkout-rooted install (from before
    # this layout existed) still has its real data sitting in $STAGE2_DIR.
    # Only files present there and absent from the new location move, so
    # this is a no-op on a second run. Model files are deliberately not in
    # this list: joblib.load() deserialises via pickle and can execute
    # arbitrary code on load, so a .joblib sitting in the checkout,
    # writable by whichever account ran git clone, must never be
    # auto-promoted into the path root loads from. See below.
    install -d -o root -g root -m 700 "$STAGE2_STATE_DIR"
    for f in stage2.db whitelist.json shared_ips.json victims.json \
             enforcement_config.json alerts_config.json stage2.log \
             anomalous_capture.csv; do
        if [[ -f "$STAGE2_DIR/$f" && ! -f "$STAGE2_STATE_DIR/$f" ]]; then
            mv "$STAGE2_DIR/$f" "$STAGE2_STATE_DIR/$f"
            info "Migrated existing $f to $STAGE2_STATE_DIR."
        fi
    done
    chown -R root:root "$STAGE2_STATE_DIR"

    for f in ddos_rf_model.joblib ddos_if_model.joblib ddos_gb_model.joblib; do
        if [[ -f "$STAGE2_DIR/$f" && ! -f "$STAGE2_STATE_DIR/$f" ]]; then
            warn "Found $f in the checkout but did not migrate it:" \
                 "a model file is loaded with joblib.load(), which can run" \
                 "arbitrary code, so one sitting in a location the checkout" \
                 "account can write to is not trusted automatically. Train" \
                 "a fresh model with 'sudo scripts/train.sh', which writes" \
                 "directly to $STAGE2_STATE_DIR, or verify $f yourself and" \
                 "copy it to $STAGE2_STATE_DIR/$f as root."
        fi
    done

    info "Updating/migrating administrative database..."
    DB_PATH="$STAGE2_STATE_DIR/stage2.db" \
        "$STAGE2_INSTALL_DIR/venv/bin/python" "$STAGE2_INSTALL_DIR/setup_admin.py"

    # Rewrite the unit unconditionally so a pre-existing unit that still
    # points at the old checkout-rooted layout gets moved onto the new one,
    # not only a fresh install. Left disabled/stopped units alone otherwise;
    # only content is refreshed here, enablement state is not touched.
    if command -v systemctl &>/dev/null; then
        # The dashboard's Merge button needs to know the same training CSV
        # path the retrain timer below uses, so one operator choice controls
        # both. Only set on the running service's own environment when
        # given; an empty TRAINING_CSV_PATH disables Merge in the UI rather
        # than guessing a path.
        STAGE2_TRAINING_ENV=""
        if [[ -n "$TRAINING_CSV" ]]; then
            STAGE2_TRAINING_ENV="Environment=\"TRAINING_CSV_PATH=$TRAINING_CSV\""
        fi
        if [[ -n "$TUNING_TAG" ]]; then
            STAGE2_TRAINING_ENV+="${STAGE2_TRAINING_ENV:+$'\n'}Environment=\"FLOD_TUNING_TAG=$TUNING_TAG\""
        fi

        cat > "$SERVICE_DIR/ddos-stage2.service" << EOF
# =============================================================================
# ddos-stage2.service, systemd unit for the DDoS mitigation Stage 2 daemon
# Regenerated by update.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# =============================================================================

[Unit]
Description=Adaptive DDoS Mitigation Stage 2 Classifier (Python)
Documentation=https://github.com/DevInBlack001/ddos-reduction-system/wiki
After=network-online.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=$STAGE2_INSTALL_DIR
ExecStart=/bin/bash -c 'source "$STAGE2_INSTALL_DIR/venv/bin/activate" && exec python3 stage2.py'
Restart=on-failure
RestartSec=5s
Environment="PYTHONUNBUFFERED=1"
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=full
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE
Environment="FLOD_STATE_DIR=$STAGE2_STATE_DIR"
Environment="FLOD_FEATURE_SET=portable"
Environment="DB_PATH=$STAGE2_STATE_DIR/stage2.db"
$STAGE2_TRAINING_ENV

[Install]
WantedBy=multi-user.target
EOF

        cat > "$SERVICE_DIR/ddos-stage2-auto-label.service" << EOF
# =============================================================================
# ddos-stage2-auto-label.service, V8's confidence gated labeling job
# Regenerated by update.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# =============================================================================

[Unit]
Description=Adaptive DDoS Mitigation Stage 2 Confidence Gated Labeling
Documentation=https://github.com/DevInBlack001/ddos-reduction-system/wiki

[Service]
Type=oneshot
User=root
Group=root
WorkingDirectory=$STAGE2_INSTALL_DIR
ExecStart=/bin/bash -c 'source "$STAGE2_INSTALL_DIR/venv/bin/activate" && exec python3 auto_label.py'
Environment="FLOD_STATE_DIR=$STAGE2_STATE_DIR"
Environment="FLOD_FEATURE_SET=portable"
Nice=10
CPUWeight=20
IOSchedulingClass=idle
EOF

        cat > "$SERVICE_DIR/ddos-stage2-auto-label.timer" << EOF
# =============================================================================
# ddos-stage2-auto-label.timer, runs the labeling job periodically rather
# than as a background thread inside the long-running Stage 2 service.
# Regenerated by update.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# =============================================================================

[Timer]
OnBootSec=$AUTO_LABEL_INTERVAL
OnUnitActiveSec=$AUTO_LABEL_INTERVAL
Persistent=true
RandomizedDelaySec=5m

[Install]
WantedBy=timers.target
EOF

        # The retrain timer needs training data to point at, and there is no
        # safe universal default for that path (see auto_label.py's freshness
        # safeguard: a model trained before a row was captured can never
        # auto-label that row, so the RF and second model must be periodically
        # retrained for the feature to keep producing output; the Isolation
        # Forest is retrained in the same job so its contamination boundary
        # doesn't go stale against live traffic either). Opt-in only,
        # rewritten unconditionally alongside the other units above when given,
        # so a re-run with an updated --training-csv also updates the unit.
        if [[ -n "$TRAINING_CSV" ]]; then
            cat > "$SERVICE_DIR/ddos-stage2-retrain.service" << EOF
# =============================================================================
# ddos-stage2-retrain.service, periodic retrain of all three models
# Regenerated by update.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# =============================================================================

[Unit]
Description=Adaptive DDoS Mitigation Stage 2 Periodic Model Retrain
Documentation=https://github.com/DevInBlack001/ddos-reduction-system/wiki

[Service]
Type=oneshot
User=root
Group=root
WorkingDirectory=$STAGE2_INSTALL_DIR
Environment="FLOD_STATE_DIR=$STAGE2_STATE_DIR"
Environment="FLOD_FEATURE_SET=portable"
Environment="MODEL_PATH=$STAGE2_STATE_DIR/ddos_rf_model.joblib"
Environment="IF_MODEL_PATH=$STAGE2_STATE_DIR/ddos_if_model.joblib"
Environment="SECOND_MODEL_PATH=$STAGE2_STATE_DIR/ddos_gb_model.joblib"
ExecCondition=/bin/bash -c 'source "$STAGE2_INSTALL_DIR/venv/bin/activate" && python3 retrain_check.py "$TRAINING_CSV" "$STAGE2_STATE_DIR/ddos_rf_model.joblib"'
ExecStart=/bin/bash -c 'source "$STAGE2_INSTALL_DIR/venv/bin/activate" && python3 train.py "$TRAINING_CSV" && python3 train_isolation_forest.py "$TRAINING_CSV" && exec python3 train_second_model.py "$TRAINING_CSV"'
Nice=10
CPUWeight=20
IOSchedulingClass=idle
EOF

            cat > "$SERVICE_DIR/ddos-stage2-retrain.timer" << EOF
# =============================================================================
# ddos-stage2-retrain.timer, runs the periodic model retrain job. All three
# models must be retrained periodically: the RF and second model because
# auto_label.py's freshness safeguard will permanently refuse to auto-label
# any newly captured traffic once they predate it, and the Isolation Forest
# because a stale one keeps scoring live traffic against a contamination
# rate and boundary selected from an increasingly old capture, which is what
# let it drift toward over-flagging real, benign live traffic as Anomalous.
# Regenerated by update.sh on $(date -u +"%Y-%m-%dT%H:%M:%SZ")
# =============================================================================

[Timer]
OnBootSec=$RETRAIN_INTERVAL
OnUnitActiveSec=$RETRAIN_INTERVAL
Persistent=true
RandomizedDelaySec=5m

[Install]
WantedBy=timers.target
EOF
            success "Systemd timer created for periodic retraining of all three models."
            RETRAIN_TIMER_INSTALLED=true
        else
            info "Skipping the retrain timer: no --training-csv given. Pass one to enable periodic retraining of all three models."
            RETRAIN_TIMER_INSTALLED=false
        fi

        systemctl daemon-reload
    fi

    success "Stage 2 updated: code and venv in $STAGE2_INSTALL_DIR, state in $STAGE2_STATE_DIR."
fi

# =============================================================================
# Atomic binary replacement
# =============================================================================
info "Replacing binary at $INSTALL_DIR/$BINARY_NAME..."

# Copy to a temp file first, then atomically move it over the old binary.
# This avoids a race window where the binary is partially written.
TMP_BINARY="$(mktemp --tmpdir="$INSTALL_DIR" "$BINARY_NAME.XXXXXX")"
install -m 755 "$BINARY_PATH" "$TMP_BINARY"
# Kept so a failed eBPF rebuild can put the matching binary back.
PREVIOUS_BINARY=""
if [[ -f "$INSTALL_DIR/$BINARY_NAME" ]]; then
    PREVIOUS_BINARY="$INSTALL_DIR/$BINARY_NAME.previous"
    cp -p "$INSTALL_DIR/$BINARY_NAME" "$PREVIOUS_BINARY"
fi
mv -f "$TMP_BINARY" "$INSTALL_DIR/$BINARY_NAME"
success "Binary updated: $INSTALL_DIR/$BINARY_NAME"

# =============================================================================
# Install the rebuilt eBPF object
# =============================================================================
# Already rebuilt above, as the unprivileged build account, only when one was
# already installed. Root's job here is just to place the result: a
# deployment on the libpcap backend has no toolchain and should not start
# needing one at update time.
EBPF_OBJ="$PROJECT_DIR/src/bpf/ddos-stage1.o"
if [[ -f "$BPF_OBJECT_DIR/ddos-stage1.o" ]]; then
    if [[ -f "$EBPF_OBJ" ]]; then
        install -o root -g root -m 644 "$EBPF_OBJ" "$BPF_OBJECT_DIR/ddos-stage1.o"
        success "eBPF object updated."
        # Root pins the XDP block map after each sensor start, because the
        # sensor account cannot reach /sys/fs/bpf. Stage 2 opens the pin.
        install -o root -g root -m 755 "$SCRIPT_DIR/pin-block-map.sh" "$BPF_OBJECT_DIR/pin-block-map.sh"
        mkdir -p "$SERVICE_DIR/$SERVICE_NAME.service.d"
        cat > "$SERVICE_DIR/$SERVICE_NAME.service.d/flod-block-map.conf" << EOF
[Service]
ExecStartPost=-+$BPF_OBJECT_DIR/pin-block-map.sh
EOF
        systemctl daemon-reload
    else
        # A new binary against the old object can refuse to start (it expects
        # maps the old object lacks), so the previous binary goes back and
        # the pair stays consistent.
        warn "eBPF rebuild FAILED. Run scripts/build-stage1.sh for the reason."
        if [[ -n "$PREVIOUS_BINARY" && -f "$PREVIOUS_BINARY" ]]; then
            mv -f "$PREVIOUS_BINARY" "$INSTALL_DIR/$BINARY_NAME"
            warn "The previous sensor binary was put back, so it still matches the"
            warn "installed object. The rest of the update is applied."
        else
            warn "There was no previous binary to put back. Start with"
            warn "--capture-mode pcap until the object builds."
        fi
    fi
fi
[[ -n "${PREVIOUS_BINARY:-}" ]] && rm -f "$PREVIOUS_BINARY"

# =============================================================================
# Reapply CAP_NET_RAW capability
# =============================================================================
if command -v setcap &>/dev/null; then
    # The binary carries no file capabilities: the systemd unit grants them to
    # the service account at exec time, and a binary any local user can run
    # with CAP_BPF could load a program of their own. Any capability left by
    # an earlier release is removed.
    setcap -r "$INSTALL_DIR/$BINARY_NAME" 2>/dev/null || true
    success "File capabilities cleared, the service unit grants them."
fi

# =============================================================================
# Restart the services (optional)
# =============================================================================
trap - EXIT
if $RESTART_SERVICE; then
    if $SERVICE2_WAS_ACTIVE; then
        info "Restarting $SERVICE2_NAME..."
        systemctl start "$SERVICE2_NAME"
        sleep 0.5
    fi
    if $SERVICE1_WAS_ACTIVE; then
        info "Restarting $SERVICE_NAME..."
        systemctl start "$SERVICE_NAME"
        sleep 0.5
    fi

    # Verify status
    if command -v systemctl &>/dev/null; then
        if $SERVICE1_WAS_ACTIVE && ! systemctl is-active --quiet "$SERVICE_NAME"; then
            warn "$SERVICE_NAME failed to start. Check: journalctl -u $SERVICE_NAME -n 20"
        fi
        if $SERVICE2_WAS_ACTIVE && ! systemctl is-active --quiet "$SERVICE2_NAME"; then
            warn "$SERVICE2_NAME failed to start. Check: journalctl -u $SERVICE2_NAME -n 20"
        elif $SERVICE2_WAS_ACTIVE && command -v journalctl &>/dev/null; then
            sleep 5
            load_failures="$(journalctl -u "$SERVICE2_NAME" --since "-60s" --no-pager -o cat 2>/dev/null \
                | grep -c "Failed to load" || true)"
            if [[ "${load_failures:-0}" -gt 0 ]]; then
                warn "Stage 2 could not load $load_failures of its models, so it is running on the safety rules"
                warn "alone. A scikit-learn upgrade makes saved models unreadable: retrain them with"
                warn "python3 train.py, train_isolation_forest.py and train_second_model.py."
            fi
        fi
    fi
fi

info ""
info "To enable the labeling job at boot and start now:"
info "    systemctl enable --now ddos-stage2-auto-label.timer"
if [[ "${RETRAIN_TIMER_INSTALLED:-false}" == true ]]; then
    info "    systemctl enable --now ddos-stage2-retrain.timer"
fi
info ""

echo ""
success "════════════════════════════════════════════"
success " Stage 1 & 2 update complete!              "
success "════════════════════════════════════════════"
echo ""
