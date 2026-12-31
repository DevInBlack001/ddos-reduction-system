"""
ipc_receiver.py: Unix domain socket listener thread.

Receives FeatureVector windows from Stage 1, runs the ML classifier plus
the adaptive safety overrides, updates shared state, and dispatches the
4-tier block/rate-limit enforcement logic.
"""

import os
import csv
import json
import math
import socket
import struct
import ipaddress
import logging
import grp
import pwd
import time
import fcntl

import config
import model_registry
import storage
import state
import db
import enforcement
import alerts
import playbooks
import interface_readings
from latency import LatencyStats
from portable_features import (PORTABLE_COLS, portable_values, rate_floor_pps_from_env,
                               rate_z_floor_fraction_from_env)

PORTABLE_RATE_Z_FLOOR_FRACTION = rate_z_floor_fraction_from_env()
PORTABLE_RATE_FLOOR_PPS = rate_floor_pps_from_env()


# Track which capture files have already logged the size-cap warning, so we
# log once per path, not on every skipped append after the cap is reached.
_capture_file_cap_warned = set()


def _maybe_alert_block(ip, victim_ip, rate, cfg):
    """Dispatch a block alert the first time this IP is blocked, then
    suppress re-alerts for cfg['block_duration_seconds'], tracks the
    ipset entry's own timeout so "still presumably blocked" doesn't need
    separate cooldown bookkeeping."""
    now = time.time()
    last = state.last_block_alert.get(ip, 0)
    if now - last < cfg["block_duration_seconds"]:
        return
    state.last_block_alert[ip] = now
    alerts.dispatch_alert(
        "FLOD System: IP Blocked",
        f"Blocked {ip} targeting {victim_ip} (sustained ~{rate:.1f} pps)."
    )


def apply_safety_overrides(pred_class, ewma_rate, mean_r, sigma_r, mean_h, sigma_h,
                            dominant_rate, entropy, dominant_ip_ratio, k_multiplier, cfg,
                            calm_rate=None, previous_bar=None, flagged=False,
                            calm_source_rate=None):
    """Deterministic, non-ML threshold checks that can force pred_class to
    Flash Crowd (1) or DDoS (2). Never skipped, including during Stage 1's
    warm-up: unlike the RandomForest and Isolation Forest, nothing here
    depends on training data, only on mean_r/sigma_r/mean_h/sigma_h, which
    are meaningful, if noisier, from a target's very first window. Skipping
    this during warm-up used to leave a target fully unenforced for its
    first 200 windows after every restart, newly added victim, or
    --clear-baseline recovery, a real, repeatedly reachable gap rather
    than a one-time startup blip.

    Returns (pred_class, extreme_dominant_rate_boundary). The second value
    is also Tier 2's own per-source block bar further down in the caller,
    same formula, same inputs; returned rather than recomputed there so
    the two can never drift apart from each other.
    """
    rate_anomaly_boundary = mean_r + k_multiplier * sigma_r
    extreme_dominant_rate_boundary = block_rate_bar(cfg, mean_r, sigma_r, calm_rate, previous_bar, flagged, calm_source_rate)
    entropy_anomaly_boundary = mean_h - k_multiplier * sigma_h

    if pred_class in (0, 1) and ewma_rate > rate_anomaly_boundary:
        if dominant_rate > extreme_dominant_rate_boundary:
            return 2, extreme_dominant_rate_boundary
        elif entropy < entropy_anomaly_boundary or dominant_ip_ratio > cfg["dominant_ip_ratio_extreme_threshold"]:
            return 2, extreme_dominant_rate_boundary
        else:
            return 1, extreme_dominant_rate_boundary
    return pred_class, extreme_dominant_rate_boundary


ANOMALOUS_CSV_HEADER = [
    "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
    "proto_ratio", "dominant_ip_ratio", "source_port_entropy", "ttl_variance",
    "fingerprint_diversity", "timestamp", "victim_ip", "if_score", "rf_verdict", "label",
]

# V8: windows captured before any RandomForest model exists. Same 13 base
# columns as ANOMALOUS_CSV_HEADER, no context columns, since no model ran
# at capture time to produce a score or a verdict. See docs/specs/2026-09-
# 13-confidence-gated-labeling-design.md.
PRETRAINING_CSV_HEADER = [
    "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
    "proto_ratio", "dominant_ip_ratio", "source_port_entropy", "ttl_variance",
    "fingerprint_diversity", "timestamp", "label",
]

# Windows the RandomForest already confidently calls DDoS, so confidence
# gated automatic labeling has a real path to new DDoS examples too, not
# only Normal and Flash Crowd. Same 13 base columns, no context columns:
# there is no Isolation Forest verdict to carry along here, DDoS is never
# checked against it. See docs/lessons-learned.md
# ("A capture path that only fed two of three classes").
DDOS_CAPTURE_CSV_HEADER = [
    "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
    "proto_ratio", "dominant_ip_ratio", "source_port_entropy", "ttl_variance",
    "fingerprint_diversity", "timestamp", "label",
]


# Rows waiting for a capture file's lock, per path. auto_label.py holds that
# lock briefly at the start and end of a run; the receive loop must not wait
# for it, so a row that cannot be written now waits here for the next append.
_pending_capture_rows = {}
_capture_file_lock_warned = set()


def _reorder_to_header(path, header):
    """Rewrite an existing capture file whose columns are the same as header
    but in another order (an older layout), so appended rows line up."""
    try:
        with open(path, newline="") as f:
            rows = list(csv.reader(f))
    except OSError:
        return
    if not rows or rows[0] == header or sorted(rows[0]) != sorted(header):
        return
    order = [rows[0].index(name) for name in header]
    tmp = f"{path}.reorder"
    try:
        with open(tmp, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(header)
            w.writerows([r[i] for i in order] for r in rows[1:] if len(r) == len(header))
        os.replace(tmp, path)
    except OSError as e:
        logging.error(f"[-] Could not reorder the columns of {path}: {e}")


def _append_csv_row(path, header, row):
    """Append one row to a capture CSV, writing the header first if the
    file does not exist yet. Shared by every capture point in this module
    so the append-and-header behaviour lives in one place. Takes an exclusive
    lock on <path>.lock around the actual write to prevent auto_label.py's
    atomic rewrite from silently losing the appended row. The lock is tried
    without waiting: if auto_label.py holds it, the row joins a bounded
    in-memory queue and is written by the next append that gets the lock.
    Skips the append if the file is already at or over PRETRAINING_MAX_BYTES,
    logging once."""
    pending = _pending_capture_rows.setdefault(path, [])
    pending.append(row)
    overflow = len(pending) - config.CAPTURE_PENDING_MAX_ROWS
    if overflow > 0:
        del pending[:overflow]
        logging.warning(f"[!] {path} stayed locked, dropped {overflow} waiting capture row(s).")

    lockfile_path = f"{path}.lock"
    lock_fd = os.open(lockfile_path, os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if path not in _capture_file_lock_warned:
                _capture_file_lock_warned.add(path)
                logging.info(f"[i] {path} is locked by auto_label.py, queuing capture rows until it is free.")
            return
        _capture_file_lock_warned.discard(path)
        try:
            # Check file size before writing; skip append if already at cap.
            try:
                file_size = os.path.getsize(path)
                if file_size >= config.PRETRAINING_MAX_BYTES:
                    # Log once per path when cap is first reached, not on every skipped row
                    if path not in _capture_file_cap_warned:
                        _capture_file_cap_warned.add(path)
                        logging.warning(
                            f"[!] {path} has reached {config.PRETRAINING_MAX_BYTES} bytes, "
                            f"skipping appends until auto_label.py trims it."
                        )
                    pending.clear()
                    return
            except OSError:
                # File doesn't exist yet, so write will create it.
                pass

            _reorder_to_header(path, header)
            write_header = not os.path.exists(path)
            try:
                with open(path, "a", newline="") as f:
                    w = csv.writer(f)
                    if write_header:
                        w.writerow(header)
                    w.writerows(pending)
                pending.clear()
            except OSError as e:
                logging.error(f"[-] Failed to write {path}: {e}")
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        os.close(lock_fd)


def _load_victim_flow_rates(victim_ip, now=None):
    """Per-source packet rate of the flows currently reaching victim_ip, from
    Stage 1's flow snapshot. Flows to other protected hosts are left out, and
    so is a snapshot older than config.FLOWS_MAX_AGE_SECS or one without a
    timestamp: Stage 1 rewrites the file about every 10 seconds, so an old
    one describes an earlier phase. Rates are summed per source across that
    source's flows, so fragmenting traffic over ports does not hide it."""
    if not os.path.exists(config.FLOWS_PATH):
        return {}
    try:
        with open(config.FLOWS_PATH, "r") as f:
            flow_data = json.load(f)
    except Exception as e:
        logging.error(f"[-] Failed to parse active flows: {e}")
        return {}
    now = time.time() if now is None else now
    try:
        age = now - float(flow_data.get("timestamp"))
    except (TypeError, ValueError):
        return {}
    if age > config.FLOWS_MAX_AGE_SECS:
        return {}
    per_source_rate = {}
    for flow in flow_data.get("active_ips", []):
        f_ip = flow.get("ip")
        if flow.get("dst") != victim_ip:
            continue
        if f_ip and f_ip not in ("Unknown", "0.0.0.0", "::"):
            per_source_rate[f_ip] = per_source_rate.get(f_ip, 0.0) + flow.get("rate", 0.0)
    return per_source_rate


def model_input_frame(model, values, default_cols):
    """One row DataFrame for model, with the columns the model was trained on
    (feature_names_in_), so a model from before V16 keeps reading its own
    columns while a V16 model also gets the protocol and flow values. Returns
    None when a column the model needs is missing from values."""
    import pandas as pd
    cols = list(getattr(model, "feature_names_in_", default_cols))
    if any(c not in values for c in cols):
        return None
    return pd.DataFrame([[values[c] for c in cols]], columns=cols)


def _base_feature_row(feature_values):
    """The 13 base columns shared by every capture format, training_data.csv's
    own column order. label is always blank: nothing at capture time
    knows what this traffic actually is."""
    return [
        f"{feature_values['entropy']:.6f}", f"{feature_values['ewma_rate']:.6f}",
        f"{feature_values['mean_h']:.6f}", f"{feature_values['mean_r']:.6f}",
        f"{feature_values['sigma_h']:.6f}", f"{feature_values['sigma_r']:.6f}",
        f"{feature_values['proto_ratio']:.6f}", f"{feature_values['dominant_ip_ratio']:.6f}",
        f"{feature_values['source_port_entropy']:.6f}", f"{feature_values['ttl_variance']:.6f}",
        f"{feature_values['fingerprint_diversity']:.6f}", f"{feature_values['timestamp']:.3f}",
        "",
    ]


# A window where all of these read exactly 0.0 saw no traffic. auto_label.py
# never labels one (DEGENERATE_FIELDS there lists the same fields), and they
# made up 36,000 of the 50,000 rows in one gateway's anomalous capture.
ZERO_TRAFFIC_FIELDS = (
    "entropy", "proto_ratio", "dominant_ip_ratio",
    "source_port_entropy", "ttl_variance", "fingerprint_diversity",
)


def _write_anomalous_row(victim_ip, if_score, rf_verdict, **feature_values):
    """Append one Anomalous window to config.ANOMALOUS_CSV_PATH for later
    review. label is left blank: nothing here knows what this traffic
    actually is, only that it looked unlike anything in training. The
    columns are training.csv's own, with victim_ip/if_score/rf_verdict
    placed before label, which stays last. Drop those three once a human
    fills in the label."""
    if all(feature_values[field] == 0.0 for field in ZERO_TRAFFIC_FIELDS):
        return
    row = _base_feature_row(feature_values)[:-1] + [victim_ip, f"{if_score:+.4f}", rf_verdict, ""]
    _append_csv_row(config.ANOMALOUS_CSV_PATH, ANOMALOUS_CSV_HEADER, row)


def _write_pretraining_row(**feature_values):
    """Append one cold-start window (no RandomForest model deployed yet)
    to config.PRETRAINING_CSV_PATH for auto_label.py to score once a model
    exists. label is left blank, same reasoning as _write_anomalous_row."""
    _append_csv_row(config.PRETRAINING_CSV_PATH, PRETRAINING_CSV_HEADER, _base_feature_row(feature_values))


def _write_ddos_capture_row(**feature_values):
    """Append one confidently classified DDoS window to
    config.DDOS_CAPTURE_CSV_PATH for auto_label.py to re-score. label is
    left blank, same reasoning as _write_anomalous_row and
    _write_pretraining_row: nothing here decides what this traffic is on
    its own, only that the deployed classifier currently reads it as
    DDoS, which a fresher pair of models still has to independently
    confirm before it becomes training data."""
    _append_csv_row(config.DDOS_CAPTURE_CSV_PATH, DDOS_CAPTURE_CSV_HEADER, _base_feature_row(feature_values))


latency_stats = LatencyStats()

# Seconds the current window has spent in each step, for the slow window warning.
step_secs = {"database": 0.0, "flows": 0.0, "enforcement": 0.0}


def _timed_enforcement(window_ts, action, *args, **kwargs):
    """Run one enforcement action and record how long it took, and how long
    after the window closed the rule was in place."""
    started = time.time()
    result = action(*args, **kwargs)
    finished = time.time()
    step_secs["enforcement"] += finished - started
    latency_stats.record("enforcement", (finished - started) * 1000.0)
    latency_stats.record("window_to_rule", (finished - window_ts) * 1000.0)
    return result


_latency_log_state = {"last": time.time()}


def _log_latency_if_due(now=None):
    interval = config.LATENCY_LOG_INTERVAL_SECS
    if interval <= 0:
        return
    now = time.time() if now is None else now
    if now - _latency_log_state["last"] < interval:
        return
    _latency_log_state["last"] = now
    if latency_stats.has_samples():
        logging.info(latency_stats.summary_line(interval))
    else:
        latency_stats.clear_p95()


def _should_capture_pretraining_row(clf, is_warmup):
    """Cold-start capture fires only before any RandomForest model exists
    (the actual "before the first model is trained" case) and never during
    warm-up, since a warm-up window's mean/sigma-derived features are not
    meaningful even to a model trained later. The Isolation Forest is a
    secondary, optional model; its absence alone does not mean this."""
    return clf is None and not is_warmup


def read_exact(conn, size):
    """Read exactly size bytes, or None when the peer closes first."""
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def block_rate_ceiling(cfg, calm_rate=None, calm_source_rate=None):
    """Highest the per-source block bar may reach: a multiple of the victim's
    calm rate when it has one, else the fixed ceiling. A calm rate for the
    busiest source adds a second, lower ceiling."""
    multiplier = cfg.get("block_rate_ceiling_multiplier", 0.0)
    if calm_rate is not None and multiplier > 0:
        ceiling = multiplier * calm_rate
    else:
        ceiling = cfg["block_rate_ceiling_pps"]
    source_multiplier = cfg.get("block_rate_source_multiplier", 0.0)
    if calm_source_rate is not None and source_multiplier > 0:
        ceiling = min(ceiling, source_multiplier * calm_source_rate)
    return max(ceiling, cfg["block_rate_floor_pps"])


def block_rate_bar(cfg, mean_r, sigma_r, calm_rate=None, previous_bar=None, flagged=False,
                   calm_source_rate=None):
    """Per-source rate that earns a block: the learned bar, kept between the
    configured floor and the ceiling. It may fall at once. While the sensor
    has the target flagged it rises by at most block_bar_max_rise_ratio per
    window above previous_bar."""
    bar = max(cfg["block_rate_floor_pps"], mean_r + cfg["block_sigma_multiplier"] * sigma_r)
    bar = min(bar, block_rate_ceiling(cfg, calm_rate, calm_source_rate))
    ratio = cfg.get("block_bar_max_rise_ratio", 0.0)
    if flagged and previous_bar is not None and ratio >= 1.0:
        bar = min(bar, previous_bar * ratio)
    return max(bar, cfg["block_rate_floor_pps"])


def update_calm_rate(calm, victim_ip, ewma_rate, cfg):
    """Move a victim's calm rate toward a Normal window's rate. The first
    Normal window sets it. A later window above calm_rate_update_ratio times
    the current value is ignored, so a baseline that has followed an attack
    cannot drag the calm rate up with it."""
    if ewma_rate <= 0:
        return
    current = calm.get(victim_ip)
    if current is None:
        calm[victim_ip] = ewma_rate
    elif ewma_rate <= current * cfg["calm_rate_update_ratio"]:
        weight = cfg["calm_rate_weight"]
        calm[victim_ip] = (1.0 - weight) * current + weight * ewma_rate


def next_unblocked_count(count, pred_class, tier_reached):
    """Run length of DDoS windows with no source blocked. Tiers 1 and 2 are the
    blocks; a window of any other class ends the run."""
    if pred_class == 2 and tier_reached not in (1, 2):
        return count + 1
    return 0


def victim_limit_due(cfg, unblocked_windows):
    """True once a flood has gone unblocked for the configured run of windows."""
    needed = cfg["victim_limit_windows"]
    return needed > 0 and unblocked_windows >= needed


def aggregate_fallback_needed(victim_ip, acted_on, per_source_rate, active_limits):
    """True when a DDoS window had no attributable source and no victim limit
    already covers the victim. Under a victim limit the per-flow fallback only
    fills the rate-limit set with forged addresses."""
    return bool(per_source_rate) and not acted_on and victim_ip not in active_limits


def verdict_origin(model_class, final_class, dominant_rate, block_bar):
    """Where a DDoS verdict came from: the model, the dominant source rate
    rule, or the entropy and dominance rule. None when the window is not DDoS."""
    if final_class != 2:
        return None
    if model_class == 2:
        return "model"
    if dominant_rate > block_bar:
        return "dominant source rate rule"
    return "entropy or dominance rule"


def class2_window_message(consecutive, hysteresis, victim_ip, block_ready, block_bar=None, origin=None):
    """The log line for one DDoS window, written for every such window so the
    count of verdicts does not depend on whether blocks are held back."""
    held = ("block actions held pending hysteresis, rate-limiting only this window."
            if not block_ready else "block actions enabled.")
    bar = "" if block_bar is None else f" Per-source block bar {block_bar:.1f} pps."
    source = "" if origin is None else f" Verdict from the {origin}."
    return f"[i] Class-2 window {consecutive}/{hysteresis} for victim {victim_ip}, {held}{bar}{source}"


def error_keeps_connection(window_in_progress, conn):
    """An error raised while handling a window whose frame was fully read
    leaves the stream in step, so the connection stays open and only that
    window is skipped. Any other error closes the connection."""
    return bool(window_in_progress and conn is not None)


def frame_header_problem(header):
    """A short description of what is wrong with a frame header, or None."""
    magic, version, length = struct.unpack(config.FRAME_HEADER_FORMAT, header)
    if magic != config.FRAME_MAGIC:
        return "the data does not start with the FLOD marker, so the sensor is not speaking this protocol."
    if version != config.WIRE_VERSION:
        return (f"the sensor sends protocol version {version} and this service reads "
                f"version {config.WIRE_VERSION}. Update both to the same release.")
    if length != config.PAYLOAD_SIZE:
        return f"the sensor announces {length} bytes per window and this service expects {config.PAYLOAD_SIZE}."
    return None


def _peer_uid(conn):
    """The connecting process's real UID, via SO_PEERCRED. Linux only,
    which is the only platform this project targets (systemd, ipset,
    iptables). Returns None if the kernel can't report it, rather than
    raising, so a caller can fail closed on that too."""
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return uid
    except OSError:
        return None


MAX_WINDOW_VALUE = 1e15


def flow_state_fields(unpacked):
    """The six V16 values from an unpacked window, in wire order, with the
    shares held to 0.0 to 1.0 and the flow count to 0.0 or more."""
    def share(v):
        return min(max(v, 0.0), 1.0)
    return (share(unpacked[24]), share(unpacked[25]), max(unpacked[26], 0.0),
            share(unpacked[27]), share(unpacked[28]), share(unpacked[29]))


def window_addresses(unpacked):
    """(dominant source, victim) as text. The two addresses are the last two
    entries of an unpacked window, after every number."""
    return decode_ip(unpacked[-2]), decode_ip(unpacked[-1])


def window_is_sane(values):
    """True when every numeric field is finite and below a generous bound.
    The timestamp is the largest legitimate value, near 2e9."""
    return all(math.isfinite(v) and abs(v) < MAX_WINDOW_VALUE for v in values)


def _bind_private_socket(path, ipc_gid):
    """Bind the listening socket so it never exists with a wider mode than
    its final one: created 0600 under a tight umask, then given the group
    and 0660 only once the group is set."""
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        server.bind(path)
    except Exception:
        server.close()
        raise
    finally:
        os.umask(old_umask)
    if ipc_gid is not None:
        try:
            os.chown(path, -1, ipc_gid)
            os.chmod(path, 0o660)
        except OSError as e:
            logging.warning(f"[!] Could not give {path} to the ddos-ipc group, leaving it root only: {e}")
    return server


def decode_ip(ip_bytes):
    try:
        ip_v6 = ipaddress.IPv6Address(ip_bytes)
        if ip_v6.ipv4_mapped:
            return str(ip_v6.ipv4_mapped)
        return str(ip_v6)
    except Exception as e:
        logging.error(f"[-] Failed to parse IP bytes: {e}")
        return "Unknown"


def run_ipc_receiver():
    # Setup ipset
    enforcement.setup_firewall()

    # Load Model
    if not os.path.exists(config.MODEL_PATH):
        logging.error(f"[-] Model not found at '{config.MODEL_PATH}'. UI will run in passive mode.")
        model_registry.record_load(config.MODEL_PATH, "The file was not found.")
        clf = None
    else:
        try:
            mismatch = model_registry.feature_set_mismatch(config.MODEL_PATH, config.FEATURE_SET)
            if mismatch:
                raise ValueError(mismatch)
            clf = storage.load_trusted_model(config.MODEL_PATH)
            # n_jobs=-1 from training is pickled into the model, but
            # inference here predicts one row at a time; parallelizing a
            # single row costs more in worker setup than it saves.
            clf.n_jobs = 1
            logging.info("[+] ML Classifier loaded successfully.")
            model_registry.record_load(config.MODEL_PATH)
        except Exception as e:
            logging.error(f"[-] Failed to load classifier, running on the safety rules only. "
                          f"Retrain it with the installed scikit-learn: {e}")
            model_registry.record_load(config.MODEL_PATH, e)
            clf = None

    # V7: the Isolation Forest, trained separately
    # (train_isolation_forest.py) from the RandomForest above, runs
    # alongside it every window rather than as a fallback. The RF says
    # what class a window looks like; the IF says whether it looks like
    # anything either model has seen at all, catching evasive traffic the
    # RF was never trained to recognise. Missing is not fatal, the same as
    # a missing RF model: this just means no Anomalous state gets raised.
    if not os.path.exists(config.IF_MODEL_PATH):
        logging.warning(f"[!] Isolation Forest not found at '{config.IF_MODEL_PATH}'. "
                         "Running without it: Anomalous will never be raised until one is trained.")
        model_registry.record_load(config.IF_MODEL_PATH, "The file was not found.")
        if_clf = None
    else:
        try:
            mismatch = model_registry.feature_set_mismatch(config.IF_MODEL_PATH, config.FEATURE_SET)
            if mismatch:
                raise ValueError(mismatch)
            if_clf = storage.load_trusted_model(config.IF_MODEL_PATH)
            if_clf.n_jobs = 1
            logging.info("[+] Isolation Forest loaded successfully.")
            model_registry.record_load(config.IF_MODEL_PATH)
        except Exception as e:
            logging.error(f"[-] Failed to load Isolation Forest, Anomalous will not be raised. "
                          f"Retrain it with the installed scikit-learn: {e}")
            model_registry.record_load(config.IF_MODEL_PATH, e)
            if_clf = None

    # /run is tmpfs and cleared on every boot, so this can't be assumed to
    # already exist, create it fresh each startup. If the ddos-ipc group
    # exists (install.sh creates it so the de-rooted Stage 1 service
    # account can still reach this socket), share the directory and socket
    # with that group; otherwise fall back to root-only, which is correct
    # when Stage 1 is still running as root.
    ipc_gid = None
    try:
        ipc_gid = grp.getgrnam("ddos-ipc").gr_gid
    except KeyError:
        pass

    # Defence in depth alongside the socket permission bits above: even a
    # process that is somehow able to connect (group membership broader
    # than intended, a permission bug) gets its actual UID checked against
    # who is expected to be on the other end, root, or the de-rooted
    # Stage 1 service account install.sh creates, rather than trusted
    # purely because the connection was accepted at all.
    rejected_windows = 0
    skipped_windows = 0
    window_in_progress = False
    expected_uids = {0}
    try:
        expected_uids.add(pwd.getpwnam("ddos-stage1").pw_uid)
    except KeyError:
        pass

    os.makedirs(config.RUNTIME_DIR, exist_ok=True)
    os.chmod(config.RUNTIME_DIR, 0o770 if ipc_gid is not None else 0o700)
    if ipc_gid is not None:
        try:
            os.chown(config.RUNTIME_DIR, -1, ipc_gid)
        except OSError as e:
            logging.warning(f"[!] Could not chgrp {config.RUNTIME_DIR} to ddos-ipc: {e}")

    if os.path.exists(config.SOCKET_PATH):
        try:
            os.remove(config.SOCKET_PATH)
        except OSError:
            pass

    try:
        # Root-owned regardless. 0600 (root only) unless the ddos-ipc group
        # exists, in which case 0660 lets the Stage 1 service account in.
        server = _bind_private_socket(config.SOCKET_PATH, ipc_gid)
        server.listen(5)
        logging.info(f"[+] IPC socket listening on: {config.SOCKET_PATH}")
    except Exception as e:
        logging.error(f"[-] Failed to bind socket to {config.SOCKET_PATH}: {e}")
        return

    conn = None
    while True:
        try:
            if conn is None:
                conn, _ = server.accept()
                peer_uid = _peer_uid(conn)
                if peer_uid not in expected_uids:
                    logging.warning(
                        f"[!] Rejected an IPC connection from uid={peer_uid}, "
                        f"expected one of {expected_uids}."
                    )
                    conn.close()
                    conn = None
                    continue
            while True:
                window_in_progress = False
                header = read_exact(conn, config.FRAME_HEADER_SIZE)
                if header is None:
                    break
                if header[:4] == config.READINGS_MAGIC:
                    # An interface report, not a window. A bad one is skipped
                    # when its length is trustworthy, and closes the
                    # connection when it is not, since the stream would be
                    # out of step.
                    report_problem = interface_readings.header_problem(header)
                    if report_problem:
                        logging.error(f"[!] Closing the sensor connection: {report_problem}")
                        break
                    body = read_exact(conn, struct.unpack(config.FRAME_HEADER_FORMAT, header)[2])
                    if body is None:
                        break
                    try:
                        interface_readings.store(interface_readings.parse_report(body))
                    except ValueError as e:
                        logging.warning(f"[!] Ignored an interface report: {e}")
                    continue
                problem = frame_header_problem(header)
                if problem:
                    logging.error(f"[!] Closing the sensor connection: {problem}")
                    break
                data = read_exact(conn, config.PAYLOAD_SIZE)
                if data is None:
                    break
                window_in_progress = True

                received_at = time.time()
                step_secs.update(database=0.0, flows=0.0, enforcement=0.0)
                unpacked = struct.unpack(config.FEATURE_VECTOR_FORMAT, data)
                if not window_is_sane(unpacked[:30]):
                    rejected_windows += 1
                    if rejected_windows == 1 or rejected_windows % 100 == 0:
                        logging.warning(
                            f"[!] Dropped a window with a non finite or out of range value "
                            f"({rejected_windows} so far)."
                        )
                    continue
                entropy = unpacked[0]
                ewma_rate = unpacked[1]
                mean_h = unpacked[2]
                mean_r = unpacked[3]
                sigma_h = unpacked[4]
                sigma_r = unpacked[5]
                proto_ratio = unpacked[6]
                dominant_ip_ratio = unpacked[7]
                timestamp = unpacked[8]
                handoff_ms = (received_at - timestamp) * 1000.0
                if 0.0 <= handoff_ms < 60000.0:
                    latency_stats.record("handoff", handoff_ms)
                proto_tcp = unpacked[9]
                proto_udp = unpacked[10]
                proto_icmp = unpacked[11]
                proto_sctp = unpacked[12]
                proto_gre = unpacked[13]
                proto_esp = unpacked[14]
                k_multiplier = unpacked[15]
                cooldown_counter = unpacked[16]
                # V5: -1.0 means no egress sensor is configured, which is not
                # the same as a measured 0% drop rate, kept as None so the
                # dashboard can show "unavailable" rather than "nothing was
                # dropped".
                egress_rate = unpacked[17] if unpacked[17] >= 0 else None
                drop_ratio = unpacked[18] if unpacked[18] >= 0 else None
                # V7: invariant under source address forgery, unlike entropy
                # above. See docs/detection.md for why that matters against
                # a randomized source flood.
                source_port_entropy = unpacked[19]
                ttl_variance = unpacked[20]
                fingerprint_diversity = unpacked[21]
                # V7: whether this window's mean/sigma came from Stage 1's
                # warm-up period rather than a converged baseline. Warm-up
                # windows are sent so the dashboard updates immediately, but
                # their mean/sigma-derived features (delta_rate, delta_entropy,
                # dominant_rate, and mean_r/sigma_r/mean_h/sigma_h themselves)
                # come from too few samples to mean anything: sigma_r can read
                # far below its own configured floor, something a converged
                # baseline can never produce. The classifiers were trained
                # entirely on converged-baseline data and have never seen
                # values like that, so they read "unfamiliar" as "anomalous"
                # rather than "still warming up". See docs/detection.md.
                is_warmup = unpacked[22] != 0.0
                loss_ratio = min(max(unpacked[23], 0.0), 1.0)
                # V16: connection and flow state. Shares in 0.0 to 1.0, plus a
                # flow count. Shown on the dashboard and written to the
                # training CSV by Stage 1; the classifiers do not read them yet.
                (syn_ratio, teardown_ratio, flow_count, flow_density,
                 flow_persistence, flow_long_lived_share) = flow_state_fields(unpacked)
                ip_str, victim_ip_str = window_addresses(unpacked)
                victim_ip_str = enforcement.resolve_victim_ip(victim_ip_str)

                # Calculate delta features
                delta_rate = ewma_rate - mean_r
                delta_entropy = entropy - mean_h

                # dominant_rate: estimated pps of the single busiest source in
                # this window. Computed once here, fed to the classifier as
                # an input feature (matches train.py's FEATURE_COLS order
                # exactly), and reused below by the enforcement guards instead
                # of each recomputing it independently.
                dominant_rate = ewma_rate * dominant_ip_ratio

                # 0.0.0.0 is the sentinel for a window with no attributable
                # dominant sender; whether a source was actually identified
                # gates both enforcement below and the incident log rows.
                dominant_ip_known = ip_str not in ("Unknown", "0.0.0.0", "::")

                # Load once per packet, operator-tunable thresholds for
                # everything below (see config.DEFAULT_ENFORCEMENT_CONFIG for
                # what each key means and why it's configurable, not
                # hardcoded).
                cfg = config.get_enforcement_config()

                pred_class = 0
                features_df = None
                rf_df = None
                if_df = None
                inference_secs = 0.0
                inference_started = time.perf_counter()
                if clf or if_clf:
                    window_values = {
                        "entropy": entropy, "ewma_rate": ewma_rate, "mean_h": mean_h,
                        "mean_r": mean_r, "sigma_h": sigma_h, "sigma_r": sigma_r,
                        "proto_ratio": proto_ratio, "dominant_ip_ratio": dominant_ip_ratio,
                        "delta_rate": delta_rate, "delta_entropy": delta_entropy,
                        "dominant_rate": dominant_rate,
                        "source_port_entropy": source_port_entropy,
                        "ttl_variance": ttl_variance,
                        "fingerprint_diversity": fingerprint_diversity,
                        "proto_tcp": proto_tcp, "proto_udp": proto_udp,
                        "proto_icmp": proto_icmp, "proto_sctp": proto_sctp,
                        "proto_gre": proto_gre, "proto_esp": proto_esp,
                        "syn_ratio": syn_ratio, "teardown_ratio": teardown_ratio,
                        "flow_count": flow_count, "flow_density": flow_density,
                        "flow_persistence": flow_persistence,
                        "flow_long_lived_share": flow_long_lived_share,
                    }
                    if config.FEATURE_SET == "portable":
                        # Matches portable_features.add_portable_features
                        # exactly. A bad divisor here must skip
                        # classification for this window, not crash the
                        # receiver loop.
                        derived = portable_values(
                            ewma_rate, mean_r, sigma_r, entropy, mean_h, sigma_h,
                            PORTABLE_RATE_Z_FLOOR_FRACTION, PORTABLE_RATE_FLOOR_PPS)
                        if derived is not None:
                            window_values["rate_z"], window_values["rate_ratio"], window_values["entropy_z"] = derived
                            default_cols = PORTABLE_COLS
                        else:
                            default_cols = None
                    else:
                        default_cols = [
                            "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
                            "proto_ratio", "dominant_ip_ratio", "delta_rate", "delta_entropy",
                            "dominant_rate", "source_port_entropy", "ttl_variance",
                            "fingerprint_diversity"
                        ]
                    if default_cols is not None:
                        rf_df = model_input_frame(clf, window_values, default_cols) if clf else None
                        if_df = model_input_frame(if_clf, window_values, default_cols) if if_clf else None
                        features_df = rf_df if rf_df is not None else if_df
                # The RandomForest does not run on a warm-up window, or a
                # window whose portable features couldn't be built: see the
                # is_warmup unpack comment above for why mean/sigma derived
                # inputs can't be trusted by a model trained entirely on
                # converged-baseline data. pred_class stays its default
                # (0, Normal) as this model's own opinion.
                if not is_warmup and clf and rf_df is not None:
                    pred_class = int(clf.predict(rf_df)[0])
                inference_secs += time.perf_counter() - inference_started

                if _should_capture_pretraining_row(clf, is_warmup):
                    _write_pretraining_row(
                        entropy=entropy, ewma_rate=ewma_rate, mean_h=mean_h, mean_r=mean_r,
                        sigma_h=sigma_h, sigma_r=sigma_r, proto_ratio=proto_ratio,
                        dominant_ip_ratio=dominant_ip_ratio, source_port_entropy=source_port_entropy,
                        ttl_variance=ttl_variance, fingerprint_diversity=fingerprint_diversity,
                        timestamp=timestamp,
                    )

                # Adaptive safety overrides. Deliberately NOT gated on
                # is_warmup, see apply_safety_overrides' own docstring.
                # extreme_dominant_rate_boundary is Tier 2's own block bar
                # further down, same value, not recomputed there.
                model_class = pred_class
                pred_class, extreme_dominant_rate_boundary = apply_safety_overrides(
                    pred_class, ewma_rate, mean_r, sigma_r, mean_h, sigma_h,
                    dominant_rate, entropy, dominant_ip_ratio, k_multiplier, cfg,
                    state.calm_rate.get(victim_ip_str),
                    state.block_bar.get(victim_ip_str),
                    cooldown_counter > 0,
                    state.calm_source_rate.get(victim_ip_str),
                )
                state.block_bar[victim_ip_str] = extreme_dominant_rate_boundary
                if pred_class == 0 and not is_warmup and cooldown_counter <= 0:
                    update_calm_rate(state.calm_rate, victim_ip_str, ewma_rate, cfg)
                    if dominant_ip_known:
                        update_calm_rate(state.calm_source_rate, victim_ip_str, dominant_rate, cfg)

                class_names = {0: "Normal", 1: "Flash Crowd", 2: "DDoS"}
                pred_name = class_names.get(pred_class, "Normal")
                rf_verdict_name = pred_name

                # V7: the Isolation Forest's opinion, independent of the
                # RandomForest's class. Only checked when the RF already
                # waved the window through (Normal or Flash Crowd): a DDoS
                # verdict is already escalated, so the IF's opinion would be
                # redundant for enforcement purposes, though it still rides
                # along in features_df/pred_class untouched, both continue
                # to drive every enforcement branch below exactly as before.
                # Anomalous is reporting only in this pass, matching this
                # project's enforcement philosophy of a deterministic,
                # auditable, operator tunable rule rather than an action
                # baked into a classifier: see docs/detection.md.
                is_anomalous = False
                if not is_warmup and if_clf and pred_class in (0, 1) and if_df is not None:
                    # -1 = outlier, 1 = inlier, IsolationForest's own convention.
                    if_started = time.perf_counter()
                    is_anomalous = int(if_clf.predict(if_df)[0]) == -1
                    inference_secs += time.perf_counter() - if_started
                    if is_anomalous:
                        pred_name = "Anomalous"
                        if_score = if_clf.decision_function(if_df)[0]
                        logging.debug(
                            f"[V7] Anomalous flagged for victim={victim_ip_str}: "
                            f"score={if_score:+.4f} "
                            f"features={if_df.iloc[0].to_dict()}"
                        )
                        _write_anomalous_row(
                            victim_ip_str, if_score, rf_verdict_name,
                            entropy=entropy, ewma_rate=ewma_rate, mean_h=mean_h, mean_r=mean_r,
                            sigma_h=sigma_h, sigma_r=sigma_r, proto_ratio=proto_ratio,
                            dominant_ip_ratio=dominant_ip_ratio, source_port_entropy=source_port_entropy,
                            ttl_variance=ttl_variance, fingerprint_diversity=fingerprint_diversity,
                            timestamp=timestamp,
                        )

                if not is_warmup and (clf or if_clf):
                    latency_stats.record("inference", inference_secs * 1000.0)

                # Confidence gated automatic labeling's only path to new DDoS
                # examples: the RandomForest already confidently calling this
                # window DDoS is a real, current signal worth capturing for a
                # fresher pair of models to independently re-confirm later,
                # the same safety bar every other automatically labeled row
                # clears. Unlike the Anomalous check above, this needs no
                # Isolation Forest opinion, the RF's own verdict is already
                # the thing being captured.
                if not is_warmup and pred_class == 2:
                    _write_ddos_capture_row(
                        entropy=entropy, ewma_rate=ewma_rate, mean_h=mean_h, mean_r=mean_r,
                        sigma_h=sigma_h, sigma_r=sigma_r, proto_ratio=proto_ratio,
                        dominant_ip_ratio=dominant_ip_ratio, source_port_entropy=source_port_entropy,
                        ttl_variance=ttl_variance, fingerprint_diversity=fingerprint_diversity,
                        timestamp=timestamp,
                    )

                # Alert on DDoS classification transitions only (not every
                # window a victim stays classified DDoS, and not on
                # Normal<->Flash Crowd changes, which aren't malicious).
                prev_class_name = state.last_classification_by_target.get(victim_ip_str)
                if pred_name == "DDoS" and prev_class_name != "DDoS":
                    alerts.dispatch_alert(
                        "FLOD System: DDoS Detected",
                        f"Victim {victim_ip_str} classified DDoS, rate={ewma_rate:.1f}pps, entropy={entropy:.3f}, dominant_ip_ratio={dominant_ip_ratio:.1%}."
                    )
                elif pred_name != "DDoS" and prev_class_name == "DDoS":
                    alerts.dispatch_alert(
                        "FLOD System: DDoS Resolved",
                        f"Victim {victim_ip_str} classification returned to {pred_name}, rate={ewma_rate:.1f}pps, entropy={entropy:.3f}."
                    )
                state.last_classification_by_target[victim_ip_str] = pred_name

                # Update live stats
                state.last_metrics = {
                    "entropy": entropy,
                    "ewma_rate": ewma_rate,
                    "mean_h": mean_h,
                    "mean_r": mean_r,
                    "sigma_h": sigma_h,
                    "sigma_r": sigma_r,
                    "proto_ratio": proto_ratio,
                    "dominant_ip_ratio": dominant_ip_ratio,
                    "timestamp": timestamp,
                    "k_multiplier": k_multiplier,
                    "cooldown": int(cooldown_counter),
                    "latest_classification": pred_name,
                    "victim_ip": victim_ip_str,
                    "egress_rate": egress_rate,
                    "drop_ratio": drop_ratio,
                    "proto_tcp": proto_tcp,
                    "proto_udp": proto_udp,
                    "proto_icmp": proto_icmp,
                    "proto_sctp": proto_sctp,
                    "proto_gre": proto_gre,
                    "proto_esp": proto_esp,
                    "source_port_entropy": source_port_entropy,
                    "ttl_variance": ttl_variance,
                    "fingerprint_diversity": fingerprint_diversity,
                    "loss_ratio": loss_ratio,
                    "syn_ratio": syn_ratio,
                    "teardown_ratio": teardown_ratio,
                    "flow_count": flow_count,
                    "flow_density": flow_density,
                    "flow_persistence": flow_persistence,
                    "flow_long_lived_share": flow_long_lived_share,
                }
                state.last_metrics_by_target[victim_ip_str] = state.last_metrics.copy()

                # Save history
                db_started = time.time()
                db.log_metrics_history(timestamp, ewma_rate, entropy, mean_h, mean_r, sigma_h, sigma_r, k_multiplier, victim_ip_str)
                step_secs["database"] += time.time() - db_started

                # Track consecutive class-2 windows per victim for block
                # hysteresis (rate-limiting is NOT gated by this, only the
                # hard-block tiers below are).
                if pred_class == 2:
                    state.consecutive_ddos_windows[victim_ip_str] = state.consecutive_ddos_windows.get(victim_ip_str, 0) + 1
                else:
                    state.consecutive_ddos_windows[victim_ip_str] = 0

                # V10: which of the four tiers below fires this window, 0 if
                # none. Purely observational, set alongside each tier's own
                # enforcement call further down; nothing here changes any
                # tier's own threshold or gating logic.
                state.last_tier_reached[victim_ip_str] = 0

                # Trigger block / rate-limit
                if pred_class == 2:
                    if ip_str not in ("Unknown", "0.0.0.0", "::"):
                        dominant_rate_threshold = mean_r + k_multiplier * sigma_r
                        # Per-source block bar: sustained rate no legitimate
                        # client/flash-crowd participant could produce.
                        # (Same formula/values as extreme_dominant_rate_boundary
                        # above, reuse it directly to guarantee they can't drift
                        # apart from each other.)
                        block_threshold = extreme_dominant_rate_boundary
                        # Softer bar for the rate-limit tier (unchanged from before).
                        flow_threshold = max(cfg["ratelimit_rate_floor_pps"], mean_r + sigma_r)
                        block_ready = state.consecutive_ddos_windows.get(victim_ip_str, 0) >= cfg["block_hysteresis_windows"]

                        # Load and aggregate active flows BY SOURCE IP once, up
                        # front, every tier below reads from this same
                        # aggregation instead of re-parsing the flows file
                        # repeatedly. Aggregating by IP (summed across all of
                        # that source's flow tuples) rather than per-flow means
                        # an attacker spreading across multiple dst ports can't
                        # dodge the per-source thresholds below by fragmenting
                        # its traffic into several smaller-looking flows.
                        flows_started = time.time()
                        per_source_rate = _load_victim_flow_rates(victim_ip_str)
                        step_secs["flows"] += time.time() - flows_started

                        acted_on = set()

                        # Tier 1, dominant-source fast path: one source
                        # clearly drives the attack (both concentrated AND
                        # fast). Gated by hysteresis like every block action.
                        if block_ready and dominant_ip_ratio >= cfg["dominant_ip_ratio_block_threshold"] and dominant_rate >= dominant_rate_threshold:
                            _timed_enforcement(timestamp, enforcement.block_ip, ip_str, victim_ip=victim_ip_str, duration=cfg["block_duration_seconds"], src_rate=dominant_rate, entropy=entropy)
                            _maybe_alert_block(ip_str, victim_ip_str, dominant_rate, cfg)
                            acted_on.add(ip_str)
                            state.last_tier_reached[victim_ip_str] = max(state.last_tier_reached[victim_ip_str], 1)

                        # Tier 2, independent per-source-rate escalation.
                        # NOT gated behind dominant_ip_ratio: a source
                        # sustaining an impossible rate gets blocked even if
                        # it's one of many sources and the AGGREGATE looks
                        # distributed. This is what closes the evasion gap,
                        # spreading across sources no longer helps once every
                        # source is still individually well above
                        # human/flash-crowd rates.
                        if block_ready:
                            for f_ip, agg_rate in per_source_rate.items():
                                if f_ip in acted_on:
                                    continue
                                if agg_rate >= block_threshold:
                                    logging.warning(
                                        f"[!] Per-source block: {f_ip} sustaining {agg_rate:.2f} pps "
                                        f"(threshold {block_threshold:.2f}) across its active flows."
                                    )
                                    _timed_enforcement(timestamp, enforcement.block_ip, f_ip, victim_ip=victim_ip_str, duration=cfg["block_duration_seconds"], src_rate=agg_rate, entropy=entropy)
                                    _maybe_alert_block(f_ip, victim_ip_str, agg_rate, cfg)
                                    acted_on.add(f_ip)
                                    state.last_tier_reached[victim_ip_str] = max(state.last_tier_reached[victim_ip_str], 2)

                        if per_source_rate:
                            logging.info(class2_window_message(
                                state.consecutive_ddos_windows.get(victim_ip_str, 0),
                                cfg["block_hysteresis_windows"], victim_ip_str, block_ready, block_threshold,
                                verdict_origin(model_class, pred_class, dominant_rate, extreme_dominant_rate_boundary)))

                        # Tier 3, softer rate-limit for sources elevated but
                        # below the hard-block bar (the original Cluster Block
                        # Mode). NOT gated by hysteresis, this is the
                        # intentionally-immediate, reversible tier.
                        tier3 = [(f_ip, agg_rate) for f_ip, agg_rate in per_source_rate.items()
                                 if f_ip not in acted_on and agg_rate >= flow_threshold]
                        if tier3:
                            _timed_enforcement(timestamp, enforcement.ratelimit_ips, tier3, duration=cfg["ratelimit_duration_seconds"], victim_ip=victim_ip_str, entropy=entropy)
                            acted_on.update(f_ip for f_ip, _ in tier3)
                            state.last_tier_reached[victim_ip_str] = max(state.last_tier_reached[victim_ip_str], 3)

                        # Tier 4, aggregate cap fallback. Class-2 verdict but
                        # nothing above matched any single source individually
                        # (fully distributed at sub-threshold per-source
                        # rates). Previously this meant doing NOTHING at all
                        # despite a confirmed DDoS classification, rate-limit
                        # every currently-active flow to the victim as a last
                        # resort so a class-2 verdict never silently goes
                        # unhandled.
                        if aggregate_fallback_needed(victim_ip_str, acted_on, per_source_rate,
                                                     enforcement.active_victim_limits()):
                            logging.warning(
                                "[!] Aggregate cap fallback: class-2 verdict but no individual "
                                "source was attributable, rate-limiting all active flows."
                            )
                            alerts.dispatch_alert(
                                "FLOD System: Aggregate Fallback Triggered",
                                f"Victim {victim_ip_str}: DDoS verdict with no individually-attributable source, "
                                f"rate-limited {len(per_source_rate)} active flows as a fallback."
                            )
                            _timed_enforcement(timestamp, enforcement.ratelimit_ips, list(per_source_rate.items()), duration=cfg["ratelimit_duration_seconds"], victim_ip=victim_ip_str, entropy=entropy)
                            state.last_tier_reached[victim_ip_str] = max(state.last_tier_reached[victim_ip_str], 4)
                        elif not per_source_rate and not acted_on:
                            logging.warning("[!] Class-2 verdict but no active flow data available to act on.")
                        elif not acted_on:
                            logging.debug(f"[i] Victim limit already covers {victim_ip_str}, no per-flow fallback.")
                elif pred_class == 1:
                    # Log flash crowd (or, if the Isolation Forest flagged
                    # it, Anomalous) incident. The row names the dominant
                    # source, so a window with none isn't a source-attributed
                    # event to log; the window itself is already captured,
                    # source-independent, in metrics_history above.
                    if dominant_ip_known:
                        db.log_incident(timestamp, ip_str, pred_name, victim_ip_str,
                                        dominant_rate, entropy)
                    # If the dominant IP rate is highly elevated during a flash crowd, apply rate-limit (not block)
                    # (dominant_rate computed once above, alongside the classifier features.)
                    dominant_rate_threshold = mean_r + k_multiplier * sigma_r
                    if dominant_ip_known and dominant_ip_ratio >= cfg["dominant_ip_ratio_block_threshold"] and dominant_rate >= dominant_rate_threshold:
                        logging.warning(
                            f"[!] Legitimate flash crowd dominant IP {ip_str} rate highly elevated "
                            f"({dominant_rate:.2f} pps). Applying rate-limit ({cfg['ratelimit_hashlimit_pps']}pps cap) as precaution."
                        )
                        # Recorded as a flash crowd cap, not as a DDoS action:
                        # the verdict here was class 1, and the dashboard
                        # separates confirmed attack sources from precautions.
                        _timed_enforcement(
                            timestamp,
                            enforcement.ratelimit_ip,
                            ip_str,
                            victim_ip=victim_ip_str,
                            duration=cfg["ratelimit_duration_seconds"],
                            src_rate=dominant_rate,
                            classification=enforcement.CLASS_RATELIMITED_FLASH,
                            entropy=entropy,
                        )
                elif pred_class == 0:
                    # Log normal (or Anomalous) traffic. Same reasoning as
                    # Flash Crowd above: no dominant source means nothing
                    # source-attributed to log, not an unnamed one.
                    if dominant_ip_known:
                        db.log_incident(timestamp, ip_str, pred_name, victim_ip_str,
                                        dominant_rate, entropy)

                # Victim level limit for floods no source carries.
                enforcement.release_expired_victim_limits()
                state.unblocked_ddos_windows[victim_ip_str] = next_unblocked_count(
                    state.unblocked_ddos_windows.get(victim_ip_str, 0),
                    pred_class,
                    state.last_tier_reached.get(victim_ip_str, 0),
                )
                if victim_limit_due(cfg, state.unblocked_ddos_windows[victim_ip_str]):
                    _timed_enforcement(
                        timestamp,
                        enforcement.limit_victim,
                        victim_ip_str,
                        enforcement.victim_limit_pps(cfg, state.calm_rate.get(victim_ip_str)),
                        cfg["victim_limit_duration_seconds"],
                    )

                # V10: playbook trigger check and stage advancement.
                #
                # The design spec calls for this immediately after
                # apply_safety_overrides(), since a playbook's trigger check
                # reads the tier the window was just classified into and
                # must run after that decision is made. In this codebase the
                # tier (1-4) is decided inside the enforcement block above,
                # not at apply_safety_overrides() time, so this runs here
                # instead, after state.last_tier_reached for this host is
                # final for the window. Same intent, later call site.
                #
                # hosts_under_attack is read from last_classification_by_target,
                # already updated for this host earlier in this same window
                # (the DDoS/Resolved alert block above); a host's own entry
                # reflects this window, every other tracked host reflects
                # its own last processed window, not necessarily this same
                # instant, which is the "once per window cycle" the design
                # spec calls for in the absence of a synchronized multi-host
                # batch boundary this project does not have.
                try:
                    hosts_under_attack = sum(
                        1 for c in state.last_classification_by_target.values() if c == "DDoS"
                    )
                    playbooks.check_and_start_runs(
                        victim_ip_str,
                        state.last_tier_reached.get(victim_ip_str, 0),
                        state.consecutive_ddos_windows.get(victim_ip_str, 0),
                        hosts_under_attack,
                        ip_str if dominant_ip_known else None,
                        now=timestamp,
                    )
                    playbooks.advance_runs(now=timestamp)
                except Exception as e:
                    logging.error(f"[-] Playbook evaluation failed: {e}")

                busy_secs = time.time() - received_at
                latency_stats.record("busy", busy_secs * 1000.0)
                if busy_secs >= config.SLOW_WINDOW_LOG_SECS:
                    logging.warning(
                        f"[!] Handling one window took {busy_secs:.1f}s "
                        f"(inference {inference_secs * 1000.0:.0f} ms, database {step_secs['database'] * 1000.0:.0f} ms, "
                        f"flow snapshot {step_secs['flows'] * 1000.0:.0f} ms, "
                        f"enforcement {step_secs['enforcement'] * 1000.0:.0f} ms), later windows queue behind it."
                    )
                _log_latency_if_due()

            conn.close()
            conn = None
        except Exception as e:
            if error_keeps_connection(window_in_progress, conn):
                skipped_windows += 1
                if skipped_windows == 1 or skipped_windows % 100 == 0:
                    logging.error(f"[-] Skipped one window after an error ({skipped_windows} so far): {e}")
                continue
            logging.error(f"[-] Socket read loop error: {e}")
            if conn is not None:
                conn.close()
            conn = None
            time.sleep(1)
