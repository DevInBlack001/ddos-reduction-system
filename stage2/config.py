"""
config.py: Path constants, wire-format constants, and the operator-tunable
enforcement threshold config (enforcement_config.json).

Sets up root logging as a side effect of being imported (every other module
imports this one, directly or transitively, before it logs anything).
"""

import os
import sys
import json
import struct
import logging

from storage import load_json_file

# Configuration Paths

# /run/ddos_stage1 (not /tmp) for the IPC socket and the active-flows file,
# /tmp is world-writable, which would let any local account race to bind the
# socket path before this process does, or plant a fake active-flows file.
RUNTIME_DIR = "/run/ddos_stage1"
SOCKET_PATH = os.path.join(RUNTIME_DIR, "stage1.sock")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_version():
    """Read version.json, the project's single source of truth for the
    release version (stage1's build.rs reads the same file at compile
    time). FLOD_VERSION_FILE overrides the path outright; otherwise this
    checks beside config.py first (where install.sh/update.sh copy it in
    a production install) and falls back to the repo root (a checkout run
    directly). Deliberately read-only: unlike load_json_file, a missing
    file must not get a default written back to it, that would silently
    paper over a real deployment mistake."""
    candidates = []
    override = os.environ.get("FLOD_VERSION_FILE")
    if override:
        candidates.append(override)
    candidates.append(os.path.join(SCRIPT_DIR, "version.json"))
    candidates.append(os.path.join(SCRIPT_DIR, "..", "version.json"))

    for path in candidates:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            continue
        try:
            with os.fdopen(fd, "r") as f:
                return json.load(f)["version"]
        except Exception:
            continue
    return "Unknown"


# Reported at startup and by /api/version so a deployed gateway can be
# identified without inspecting files.
VERSION = _load_version()

# Every path below defaults to living beside this file, which is what a
# checkout run directly (scripts/run.sh, development) wants. A production
# install is different on purpose: install.sh copies the Stage 2 code into
# a root-owned directory and points these at root-owned locations instead
# (FLOD_STATE_DIR under /var/lib, models under /var/lib, DB_PATH already
# followed this pattern before the rest did). The code that reads a model
# file or a JSON config as root should never be reading something an
# operator's ordinary login account can still write to; see
# docs/security.md for the reasoning in full. FLOD_STATE_DIR is a single
# override point for everything that isn't already independently
# overridable, so a systemd unit only has to set one variable, not eight.
_STATE_DIR = os.environ.get("FLOD_STATE_DIR", SCRIPT_DIR)

# FLOD_FEATURE_SET must match whatever set the loaded RF/IF models were
# actually trained with (train.py/train_isolation_forest.py read the same
# variable). ipc_receiver.py builds the feature vector accordingly; a
# mismatch between this and the model on disk fails loudly on the first
# window (scikit-learn rejects a DataFrame whose columns don't match what
# the model was fit on) rather than silently mispredicting.
from portable_features import feature_set_from_env
try:
    FEATURE_SET = feature_set_from_env()
except ValueError as e:
    logging.error(f"[-] {e}")
    FEATURE_SET = "local"

MODEL_PATH = os.environ.get("MODEL_PATH", os.path.join(_STATE_DIR, "ddos_rf_model.joblib"))
# V7: the Isolation Forest, trained separately (train_isolation_forest.py)
# from the RandomForest above (train.py). Both load and run every window.
IF_MODEL_PATH = os.environ.get("IF_MODEL_PATH", os.path.join(_STATE_DIR, "ddos_if_model.joblib"))
FEATURE_VECTOR_FORMAT = "<30d16s16s"  # 30 x f64 (240 bytes) + 16-byte dominant IP + 16-byte victim IP = 272 bytes
PAYLOAD_SIZE = struct.calcsize(FEATURE_VECTOR_FORMAT)
FRAME_HEADER_FORMAT = "<4sHH"  # magic, protocol version, payload length
FRAME_HEADER_SIZE = struct.calcsize(FRAME_HEADER_FORMAT)
FRAME_MAGIC = b"FLOD"
WIRE_VERSION = 4

# V15: per interface readings share the socket with the windows above, told
# apart by their own magic. One record per interface: name, direction
# (0 ingress, 1 egress), flags (bit 0 unusual, bit 1 baseline ready),
# cumulative packets, packets per second, loss ratio (-1.0 when the sensor does
# not measure loss per interface), the interface's own mean rate and the rate
# above which it is unusual.
READINGS_MAGIC = b"FLOU"
READINGS_VERSION = 2
READINGS_RECORD_FORMAT = "<16sBB6xQdddd"
READINGS_RECORD_SIZE = struct.calcsize(READINGS_RECORD_FORMAT)
# Twice the sensor's --max-interfaces ceiling (256 per side), so any sensor
# setting is accepted. FLOD_READINGS_MAX_RECORDS lowers it on a small host.
READINGS_MAX_RECORDS = max(2, min(int(os.environ.get("FLOD_READINGS_MAX_RECORDS", "512")), 512))
# A reading older than this many seconds is shown as stale.
READINGS_STALE_SECS = 5.0

# V7: every window the Isolation Forest flags Anomalous gets appended here,
# in the same column order training.csv uses, plus context columns for a
# human to go investigate with. label is left blank; nothing fills it in
# automatically. See docs/training.md#reviewing-anomalous-traffic.
ANOMALOUS_CSV_PATH = os.environ.get("ANOMALOUS_CSV_PATH", os.path.join(_STATE_DIR, "anomalous_capture.csv"))
# V8: windows captured before any RandomForest model exists, no capture
# path in production has ever existed for these before. label is blank
# the same way anomalous_capture.csv's is, filled in by auto_label.py
# once a model exists to score it. See docs/specs/2026-09-13-confidence-
# gated-labeling-design.md.
PRETRAINING_CSV_PATH = os.environ.get("PRETRAINING_CSV_PATH", os.path.join(_STATE_DIR, "pretraining_capture.csv"))
# Windows the RandomForest already confidently calls DDoS. The Isolation
# Forest is never consulted for these (see the pred_class in (0, 1) check
# around ANOMALOUS_CSV_PATH's own write site), so without this path DDoS
# never had any way into confidence gated automatic labeling, the training
# set only ever grew Normal and Flash Crowd. auto_label.py re-scores
# these the same way, same agreement, confidence, and freshness checks,
# before any of it reaches training data. See docs/lessons-learned.md
# ("A capture path that only fed two of three classes") for the full
# reasoning this closes.
DDOS_CAPTURE_CSV_PATH = os.environ.get("DDOS_CAPTURE_CSV_PATH", os.path.join(_STATE_DIR, "ddos_capture.csv"))
# Rows auto_label.py has confidently labeled, staged here rather than
# written into training_data.csv directly: nothing enters the
# authoritative training set without a deliberate, recorded merge, the
# same discipline every past merge in this project's history already
# follows, this only removes the per-row manual labeling effort.
AUTO_LABELED_CSV_PATH = os.environ.get("AUTO_LABELED_CSV_PATH", os.path.join(_STATE_DIR, "auto_labeled_capture.csv"))
# V8: a second, independently trained classifier auto_label.py checks
# agreement against before trusting a label. Never loaded by
# ipc_receiver.py; only auto_label.py and train_second_model.py touch it.
SECOND_MODEL_PATH = os.environ.get("SECOND_MODEL_PATH", os.path.join(_STATE_DIR, "ddos_gb_model.joblib"))
# Seconds between the "Latency: summary" log lines Stage 2 writes (window
# handoff, inference, enforcement, and window close to rule applied). 0
# turns them off. A starting point, not a proven value.
LATENCY_LOG_INTERVAL_SECS = float(os.environ.get("LATENCY_LOG_INTERVAL_SECS", "30"))
# Seconds between the host and process load samples the incident report reads.
# 0 turns sampling off. A starting point, not a proven value.
SYSTEM_SAMPLE_INTERVAL_SECS = float(os.environ.get("FLOD_SYSTEM_SAMPLE_INTERVAL_SECS", "10"))
# V10: where a playbook's report stage writes its PDF, since it fires mid
# incident rather than waiting for an operator to pull one from the
# Incident Response page. See docs/specs/2026-09-13-playbooks-design.md.
PLAYBOOK_REPORTS_DIR = os.environ.get("PLAYBOOK_REPORTS_DIR", os.path.join(_STATE_DIR, "playbook_reports"))
# Starting points, not proven values, same convention as every other
# tuning default in this project.
AUTO_LABEL_DELAY_HOURS = float(os.environ.get("AUTO_LABEL_DELAY_HOURS", "24"))
AUTO_LABEL_CONFIDENCE_THRESHOLD = float(os.environ.get("AUTO_LABEL_CONFIDENCE_THRESHOLD", "0.90"))
AUTO_LABEL_MAX_QUEUE_ROWS = int(os.environ.get("AUTO_LABEL_MAX_QUEUE_ROWS", "50000"))
# Where the dashboard's Merge button appends staged auto-labeled rows.
# Empty by default, no path is guessed: the same "no safe universal
# default" reasoning the retrain timer's own --training-csv flag
# already uses. install.sh/update.sh write this from that same flag, so
# one operator choice controls both the periodic retrain target and
# what the dashboard merges into. Merge is disabled in the UI, and the
# API refuses the request, while this is unset.
TRAINING_CSV_PATH = os.environ.get("TRAINING_CSV_PATH", "")
# Maximum bytes for pretraining_capture.csv and anomalous_capture.csv before
# new appends are skipped. Cold-start capture can run for hours without a model;
# unbounded file growth to gigabytes is possible on heavy traffic. Starting point
# of 50 MB; adjust downward on constrained systems or upward if trimming needs to
# run less frequently.
PRETRAINING_MAX_BYTES = int(os.environ.get("PRETRAINING_MAX_BYTES", "52428800"))

DB_PATH = os.environ.get("DB_PATH", os.path.join(_STATE_DIR, "stage2.db"))
WHITELIST_PATH = os.environ.get("WHITELIST_PATH", os.path.join(_STATE_DIR, "whitelist.json"))
# V5: IPs known to front many hosts (carrier NAT, corporate egress, proxies).
# Never hard-blocked, see enforcement.block_ip().
SHARED_IPS_PATH = os.environ.get("SHARED_IPS_PATH", os.path.join(_STATE_DIR, "shared_ips.json"))
VICTIMS_PATH = os.environ.get("VICTIMS_PATH", os.path.join(_STATE_DIR, "victims.json"))
FLOWS_PATH = os.path.join(RUNTIME_DIR, "active_flows.json")
# Stage 1 rewrites the flow snapshot about every 10 seconds. A snapshot older
# than this is treated as absent, so a stopped or restarted sensor cannot
# leave enforcement acting on flows from an earlier phase. A starting point.
FLOWS_MAX_AGE_SECS = float(os.environ.get("FLOD_FLOWS_MAX_AGE_SECS", "30"))
# A window whose handling takes at least this long is logged, so a stall in
# Stage 2 shows up as a slow window and not only as late arrivals.
SLOW_WINDOW_LOG_SECS = float(os.environ.get("FLOD_SLOW_WINDOW_LOG_SECS", "1.0"))
# Capture rows held in memory while auto_label.py owns a capture file's lock.
# Beyond this the oldest waiting rows are dropped, so the receive loop never
# waits on the lock and memory stays bounded. A starting point.
CAPTURE_PENDING_MAX_ROWS = int(os.environ.get("FLOD_CAPTURE_PENDING_MAX_ROWS", "5000"))
ENFORCEMENT_CONFIG_PATH = os.environ.get("ENFORCEMENT_CONFIG_PATH", os.path.join(_STATE_DIR, "enforcement_config.json"))

# Which firewall backends enforce: mode (auto, all, ask or list) and names.
# FLOD_FIREWALL overrides it. See firewall.py.
FIREWALL_CONFIG_PATH = os.environ.get("FIREWALL_CONFIG_PATH", os.path.join(_STATE_DIR, "firewall_config.json"))
ALERTS_CONFIG_PATH = os.environ.get("ALERTS_CONFIG_PATH", os.path.join(_STATE_DIR, "alerts_config.json"))

STAGE1_UNIT_PATH = "/etc/systemd/system/ddos-stage1.service"


def get_sniffer_interfaces():
    """(ingress, egress) interface names read from the Stage 1 unit file.

    Either may be None, the unit isn't installed (running from source),
    or --egress-interface simply wasn't passed. Callers report what is
    actually configured rather than substituting a guess.
    """
    ingress = None
    egress = None
    try:
        with open(STAGE1_UNIT_PATH, "r") as f:
            parts = f.read().split()
        for i, part in enumerate(parts):
            if i + 1 >= len(parts):
                break
            if part == "--interface":
                ingress = parts[i + 1]
            elif part == "--egress-interface":
                egress = parts[i + 1]
    except Exception:
        pass
    return ingress, egress


def get_sniffer_interface_lists():
    """(ingress list, egress list) read from the Stage 1 unit file.

    A flag may repeat or carry a comma separated list, so a gateway with
    several interfaces reports all of them. Both lists are empty when the unit
    isn't installed."""
    ingress = []
    egress = []
    try:
        with open(STAGE1_UNIT_PATH, "r") as f:
            parts = f.read().split()
        for i, part in enumerate(parts):
            if i + 1 >= len(parts):
                break
            if part not in ("--interface", "--egress-interface"):
                continue
            names = [n.strip() for n in parts[i + 1].split(",") if n.strip()]
            target = ingress if part == "--interface" else egress
            for name in names:
                if name not in target:
                    target.append(name)
    except Exception:
        pass
    return ingress, egress


def tls_enabled():
    """True when both TLS files are present, so the server will serve HTTPS.

    Checked at request time rather than cached, because install.sh may
    generate the certificate after the process has already started."""
    return os.path.exists(TLS_CERT_PATH) and os.path.exists(TLS_KEY_PATH)


# Address the dashboard listens on. All interfaces by default, so operators on
# the management network can reach it; set FLOD_BIND_HOST to a single address
# (or 127.0.0.1 behind a reverse proxy) to narrow it.
BIND_HOST = os.environ.get("FLOD_BIND_HOST", "0.0.0.0")


def _env_int(name, default):
    try:
        value = int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


# Absolute session lifetime, on top of the sliding idle timeout. A starting
# point, not a proven value.
SESSION_MAX_AGE_SECS = _env_int("FLOD_SESSION_MAX_AGE_SECS", 12 * 3600)

# Row cap for the CSV log export. A starting point, not a proven value.
CSV_EXPORT_MAX_ROWS = _env_int("FLOD_CSV_EXPORT_MAX_ROWS", 100000)

# Fraction of an ipset's maxelem at which a capacity warning is logged.
IPSET_WARN_FRACTION = 0.80


def allow_private_alert_targets():
    """True when alert webhooks and SMTP may point at private addresses."""
    return os.environ.get("FLOD_ALLOW_PRIVATE_ALERT_TARGETS", "").lower() in ("1", "true", "yes")


TLS_CERT_PATH = os.environ.get("TLS_CERT_PATH", "/etc/ddos_stage2/tls/cert.pem")
TLS_KEY_PATH = os.environ.get("TLS_KEY_PATH", "/etc/ddos_stage2/tls/key.pem")

# Enforcement thresholds, a deterministic, operator-tunable rule set
# (not statistically self-adjusted), editable live from the dashboard.

DEFAULT_ENFORCEMENT_CONFIG = {
    # Tier 1 fast-path gate: how concentrated traffic must be on one source
    # before that source alone is enough to justify a block.
    "dominant_ip_ratio_block_threshold": 0.40,
    # Classification override: dominant_ip_ratio above this forces DDoS
    # regardless of entropy (a near-single-source flood is unambiguous).
    "dominant_ip_ratio_extreme_threshold": 0.75,
    # Floor under block_threshold/extreme_dominant_rate_boundary so a
    # near-idle victim's baseline can't produce an absurdly low bar.
    "block_rate_floor_pps": 300.0,
    # Ceiling over the per-source block bar. The bar scales with the learned
    # aggregate rate, which rises when an attack is accepted as the new
    # baseline, and then no single source reaches it. The ceiling is this
    # multiple of the victim's calm rate (the smoothed rate of its windows
    # classified Normal); 0 turns the relative ceiling off. Starting points,
    # not measured optima.
    "block_rate_ceiling_multiplier": 20.0,
    # A second ceiling that follows the sources rather than the aggregate: this
    # multiple of the calm rate of the victim's busiest source in Normal
    # windows. Crowd traffic lifts the aggregate calm rate without lifting what
    # one source sends, so this keeps the bar below real attack sources. 0
    # turns it off. Starting point, not a measured optimum.
    "block_rate_source_multiplier": 10.0,
    # Largest factor the per-source block bar may rise by in one window while
    # the sensor has the target flagged. A baseline that accepts a flood after
    # a long run of flagged windows would otherwise lift the bar above every
    # source; 1.0 holds it. When the target is calm the bar follows the learned
    # value freely. Starting point, not a measured optimum.
    "block_bar_max_rise_ratio": 1.0,
    # Fixed ceiling in packets per second, used until a victim has a calm
    # rate (after a restart of Stage 2, before its first Normal window) and
    # when the multiplier is 0.
    "block_rate_ceiling_pps": 1000.0,
    # Weight of each Normal window in the calm rate, and the largest jump
    # over the current calm rate that a window may make and still update it
    # (a window above that is not treated as calm).
    "calm_rate_weight": 0.02,
    "calm_rate_update_ratio": 2.0,
    # Floor under flow_threshold (the softer rate-limit tier).
    "ratelimit_rate_floor_pps": 50.0,
    # Sigma multiplier shared by Tier 2's per-source block_threshold and the
    # classification override's extreme_dominant_rate_boundary, kept as
    # ONE value so the two stay consistent with each other by construction.
    "block_sigma_multiplier": 10.0,
    # Consecutive class-2 windows required before a block action (not
    # rate-limit) is allowed to fire.
    "block_hysteresis_windows": 2,
    # ipset entry lifetime for auto-triggered blocks/rate-limits (self-heal).
    "block_duration_seconds": 3600,
    "ratelimit_duration_seconds": 3600,
    # The actual pps cap enforced by the ddos_ratelimit iptables hashlimit
    # rule. Unlike the others, changing this requires live iptables rule
    # surgery (see enforcement.update_ratelimit_hashlimit()), not just a
    # Python read.
    "ratelimit_hashlimit_pps": 50,
    # Victim level limit for floods no single source carries (spoofed or
    # widely distributed). After this many consecutive DDoS windows with no
    # source blocked, traffic to the victim is capped at the larger of the
    # floor and the multiplier times its calm rate, for the duration below.
    # 0 windows turns it off. Starting points, not measured optima.
    "victim_limit_windows": 3,
    "victim_limit_multiplier": 5.0,
    "victim_limit_floor_pps": 500.0,
    "victim_limit_duration_seconds": 120,
}


# (low, high) accepted on save, both inclusive. Starting points chosen to
# reject typos and absurd values, not proven limits for every network.
ENFORCEMENT_BOUNDS = {
    "dominant_ip_ratio_block_threshold": (0.0, 1.0),
    "dominant_ip_ratio_extreme_threshold": (0.0, 1.0),
    "block_rate_floor_pps": (0.0, 10_000_000.0),
    "block_rate_ceiling_pps": (0.0, 10_000_000.0),
    "block_rate_ceiling_multiplier": (0.0, 10_000.0),
    "block_rate_source_multiplier": (0.0, 10_000.0),
    "block_bar_max_rise_ratio": (1.0, 1000.0),
    "calm_rate_weight": (0.0001, 1.0),
    "calm_rate_update_ratio": (1.0, 1000.0),
    "ratelimit_rate_floor_pps": (0.0, 10_000_000.0),
    "block_sigma_multiplier": (0.0, 1000.0),
    "block_hysteresis_windows": (0, 1000),
    "block_duration_seconds": (1, 7 * 86400),
    "ratelimit_duration_seconds": (1, 7 * 86400),
    "ratelimit_hashlimit_pps": (1, 1_000_000),
    "victim_limit_windows": (0, 1000),
    "victim_limit_multiplier": (1.0, 10_000.0),
    "victim_limit_floor_pps": (1.0, 10_000_000.0),
    "victim_limit_duration_seconds": (1, 86400),
}

# Same idea for the numeric fields of a playbook definition.
PLAYBOOK_BOUNDS = {
    "min_tier": (1, 4),
    "target_tier": (1, 4),
    "consecutive_windows": (1, 10000),
    "min_hosts_simultaneously": (1, 1000),
    "delay_seconds": (0, 7 * 86400),
}


def get_enforcement_config():
    """Load enforcement config, merged over defaults so a partially-old
    saved file (missing newer keys) still works."""
    saved = load_json_file(ENFORCEMENT_CONFIG_PATH, DEFAULT_ENFORCEMENT_CONFIG)
    return {**DEFAULT_ENFORCEMENT_CONFIG, **saved}


# Alerting (Discord webhook + SMTP email), disabled by default.
# alerts_config.json is chmod 0600, same as stage2.db/enforcement_config.json.

DEFAULT_ALERTS_CONFIG = {
    "discord_enabled": False,
    "discord_webhook_url": "",
    "email_enabled": False,
    "smtp_host": "smtp.gmail.com",
    "smtp_port": 587,
    "smtp_username": "",
    "smtp_app_password": "",
    "email_recipients": [],
    "telegram_enabled": False,
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "webhook_enabled": False,
    "webhook_url": "",
    "webhook_headers": {},
}


def get_alerts_config():
    saved = load_json_file(ALERTS_CONFIG_PATH, DEFAULT_ALERTS_CONFIG)
    return {**DEFAULT_ALERTS_CONFIG, **saved}


# Logging

# Mirrors stage1's RUST_LOG: default INFO in production, raised to DEBUG for
# a single run without editing this file, e.g. to see the V7 Anomalous
# feature-vector dump in ipc_receiver.py.
_LOG_LEVEL = getattr(logging, os.environ.get("FLOD_LOG_LEVEL", "INFO").upper(), logging.INFO)

_LOG_PATH = os.environ.get("STAGE2_LOG_PATH", os.path.join(_STATE_DIR, "stage2.log"))

logging.basicConfig(
    level=_LOG_LEVEL,
    format="%(asctime)s [%(levelname)s] stage2: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler(_LOG_PATH, mode="a")
    ]
)
