//! The analysis thread.
//!
//! Receives packet metadata from capture and runs three layers per protected
//! host:
//!
//!   1. Per packet: record the source address in this window's histogram.
//!   2. Per window: compute normalized entropy `h`, and the smoothed rate `r`
//!      from the window's own elapsed time. Entropy resets each window, the
//!      rate does not.
//!   3. Per window: feed both into their accumulators and flag the window if
//!      `r` is above its boundary or `h` below its.
//!
//! A flagged window, or the heartbeat, sends a feature vector to Stage 2.
//!
//! Nothing fires during warm-up, since mean and variance are meaningless on a
//! handful of samples. `k` sets how far from the mean a boundary sits and is
//! configurable: higher is less sensitive, lower fires on flash crowds.

use crate::{
    capture::{Direction, PacketMeta, Protocol},
    entropy::MIN_PACKETS_TO_CLOSE,
    ipc::{FeatureVector, IpcSocket, FLAG_ENTROPY_ANOMALY, FLAG_RATE_ANOMALY},
    persistence::{self, PersistedState},
    state::{AnalysisConfig, TargetState},
};
use crossbeam_channel::{Receiver, RecvTimeoutError};
use log::{info, warn};
use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH, Instant};

/// How long to wait for a packet before ticking the window-close check anyway.
///
/// Without this the analysis loop only advances when a packet arrives, so a
/// lull means no window ever closes: the EWMA stops decaying, the cooldown
/// counter stops decrementing, and Stage 2 stops receiving telemetry. That is
/// worst immediately after a successful block, when traffic to the victim
/// drops to near zero by design.
const WINDOW_TICK: Duration = Duration::from_millis(250);

/// How often a target reports even when nothing is wrong.
///
/// The dashboard's per target panels read whatever this last delivered, so
/// this is how stale a quiet target's figures can get. It used to be 10
/// seconds, which combined with the dashboard's own polling to leave a quiet
/// target looking frozen for up to twenty.
const HEARTBEAT_SECS: f64 = 2.0;

/// Whether this window may update the baseline and be saved to disk.
///
/// A flagged window normally freezes the baseline, which is what stops a slow
/// ramp attacker from teaching the sensor that their flood is normal.
///
/// The exception is a window flagged only on entropy, at a normal rate, with
/// traffic spread across many sources. That combination cannot be a
/// concentrated flood: low entropy means concentration, and concentration
/// would show up as a high dominant ratio. Without the exception, an entropy
/// boundary sitting too close to the mean freezes the baseline permanently,
/// so the standard deviation can never grow to reflect real variation and the
/// false positives sustain themselves.
fn window_is_clean(
    anomaly_flags: u8,
    cooldown_counter: usize,
    dominant_ip_ratio: f64,
    distributed_dominance: f64,
    rate: f64,
    rate_ceiling: f64,
) -> bool {
    if cooldown_counter > 0 {
        return false;
    }
    if anomaly_flags == 0 {
        return true;
    }
    anomaly_flags == FLAG_ENTROPY_ANOMALY
        && dominant_ip_ratio < distributed_dominance
        && rate <= rate_ceiling
}

/// Updates the consecutive-frozen-windows counter for one window and
/// decides whether this window should be treated as clean: either
/// naturally, per `window_is_clean`, or because the freeze has now lasted
/// longer than `max_baseline_freeze_windows`. Returns the counter's new
/// value and the clean/not-clean decision.
///
/// Sustained legitimate growth otherwise freezes the baseline permanently:
/// each window it stays above the stale boundary re-flags, which re-arms
/// cooldown, which keeps the gate closed, and nothing in that loop ever
/// lets the boundary move to catch up. This is the escape hatch, bounded
/// and configurable rather than indefinite: an attacker can force it open
/// only by sustaining elevated traffic for longer than
/// `max_baseline_freeze_windows`, the same tradeoff a target's very first
/// warm-up already makes for its initial baseline. The entropy-only
/// exception `window_is_clean` already grants is unaffected, since it
/// already returns clean well before this bound is ever reached.
fn apply_freeze_escape(
    naturally_clean: bool,
    consecutive_frozen_windows: u64,
    max_baseline_freeze_windows: u64,
) -> (u64, bool) {
    if naturally_clean {
        return (0, true);
    }
    let updated = consecutive_frozen_windows + 1;
    if updated > max_baseline_freeze_windows {
        (0, true)
    } else {
        (updated, false)
    }
}

/// V11: whether the fast mean currently sits within `tolerance` of the slow
/// accumulator's mean, as a fraction of the slow mean.
///
/// `slow_mean` updates every window unconditionally, including while
/// `fast_mean` is frozen during a flagged run, so the two agreeing despite
/// that freeze is a candidate for traffic drift: an attack-shaped
/// spike moves `fast_mean` immediately but barely nudges a tracker with
/// several times the recency memory, so the gap would stay wide, not close.
fn fast_slow_gap_within_tolerance(fast_mean: f64, slow_mean: f64, tolerance: f64) -> bool {
    slow_mean > 0.0 && (fast_mean - slow_mean).abs() / slow_mean <= tolerance
}

/// V11: companion to `apply_freeze_escape` below, tracking a second,
/// independent path out of a frozen baseline. Resets whenever the window is
/// naturally clean (nothing to confirm) or the gap widens again (the
/// candidate did not hold): only a *sustained* run of narrow-gap windows
/// counts, not an isolated one, since a spike can briefly land close to the
/// slow mean by coincidence.
fn apply_drift_confirmation(
    naturally_clean: bool,
    gap_within_tolerance: bool,
    consecutive_drift_candidate_windows: u64,
    drift_confirm_windows: u64,
) -> (u64, bool) {
    if naturally_clean || !gap_within_tolerance {
        return (0, false);
    }
    let updated = consecutive_drift_candidate_windows + 1;
    if updated >= drift_confirm_windows {
        (0, true)
    } else {
        (updated, false)
    }
}

/// How far the running mean may sit from the peacetime reference before it is
/// treated as poisoned and reverted.
const MAX_BASELINE_DRIFT: f64 = 0.50;

/// Whether the running mean has drifted far enough from the slow reference to
/// look like poisoning rather than ordinary variation.
fn baseline_has_drifted(mean: f64, reference: f64) -> bool {
    reference > 0.0 && (mean - reference).abs() / reference > MAX_BASELINE_DRIFT
}

/// Rate multiplier after entropy-guided scaling and the emergency volume
/// override.
///
/// A raw rate `cfg.emergency_volume_sigma` standard deviations above the mean
/// bypasses entropy scaling entirely, so a high-entropy flood cannot raise
/// its own detection threshold without bound. Shared by the live boundary
/// and the cooldown-triggering "real anomaly" check, which apply the same
/// scaling against different `k` values.
/// Rate sigma floor scaled by the target's own mean, mirroring `ceiling_r`
/// one line below it in the window close pipeline. `rate_sigma_floor`
/// remains the absolute backstop for a target still near zero during
/// warm-up, so a fresh target is not floored at a fraction of nothing.
fn scaled_rate_floor(cfg: &AnalysisConfig, mean_rate: f64) -> f64 {
    (cfg.rate_sigma_floor_ratio * mean_rate).max(cfg.rate_sigma_floor)
}

fn scaled_rate_k(cfg: &AnalysisConfig, base_k: f64, r: f64, mean_rate: f64, sigma_r: f64, h: f64, mean_h: f64) -> f64 {
    if r > mean_rate + cfg.emergency_volume_sigma * sigma_r {
        base_k
    } else {
        let divisor = if mean_h > 0.0 { mean_h } else { cfg.entropy_k_fallback };
        base_k * (h / divisor).max(1.0)
    }
}

/// Where per window observations come from.
///
/// Both arms end up filling the same accumulators on `TargetState`, so the
/// window close below is identical either way and cannot tell them apart.
pub enum PacketSource {
    /// One `PacketMeta` per packet, from the libpcap capture threads.
    Channel(Receiver<PacketMeta>),
    /// Counts already totalled in kernel maps, drained once per tick.
    Kernel(Box<crate::kernel::KernelCapture>),
}

/// Get the state for a protected host, creating it and restoring any saved
/// baseline on first sight.
///
/// Returns `None` once the cap is reached: 100 without a configured target
/// list, `--max-targets` with one, so a wide victim subnet cannot grow state
/// without bound.
fn ensure_target<'a>(
    targets_map: &'a mut HashMap<IpAddr, TargetState>,
    victim: IpAddr,
    cfg: &AnalysisConfig,
    persisted: &Option<PersistedState>,
) -> Option<&'a mut TargetState> {
    if !targets_map.contains_key(&victim) {
        let cap = if cfg.victim_targets.is_none() { 100 } else { cfg.max_targets };
        if targets_map.len() >= cap {
            return None;
        }
        let restored = persistence::lookup(persisted, &victim);
        if let Some(ref r) = restored {
            info!(
                "Analysis [victim={}]: restored baseline from persisted state (rate n={}, entropy n={}/{}).",
                victim, r.rate_n, r.entropy_n, crate::welford::WARMUP_WINDOWS
            );
        }
        let mut state = TargetState::new(
            cfg.ewma_alpha,
            cfg.welford_max_n,
            cfg.slow_welford_max_n,
            restored.as_ref(),
        );
        state.set_source_limits(cfg.max_exact_sources, cfg.sketch_width, cfg.sketch_promote_packets);
        targets_map.insert(victim, state);
    }
    targets_map.get_mut(&victim)
}

/// A live label of this value writes no row for the window. Used to leave out the
/// ramp before a generator reaches its rate and the tail after it stops.
pub const SKIP_TRAIN_LABEL: u8 = 255;

/// Whether a window is written to the training CSV under this label.
fn train_row_wanted(label: u8) -> bool {
    label != SKIP_TRAIN_LABEL
}

/// Column header of the `--train-csv` file. `label` is always the last column.
pub const TRAIN_CSV_HEADER: &str = "entropy,ewma_rate,mean_h,mean_r,sigma_h,sigma_r,\
proto_ratio,dominant_ip_ratio,source_port_entropy,ttl_variance,fingerprint_diversity,\
timestamp,syn_ratio,teardown_ratio,flow_count,flow_density,flow_persistence,\
flow_long_lived_share,proto_tcp,proto_udp,proto_icmp,proto_sctp,proto_gre,proto_esp,label";

/// Whether an existing training file starts with this sensor's header.
fn csv_header_matches(path: &str) -> bool {
    use std::io::{BufRead, BufReader, Read};
    match std::fs::File::open(path) {
        Ok(f) => {
            let mut first = String::new();
            // An empty file has no header to disagree with.
            match BufReader::new(f).take(4096).read_line(&mut first) {
                Ok(0) => true,
                Ok(_) => first.trim_end() == TRAIN_CSV_HEADER,
                Err(_) => false,
            }
        }
        Err(_) => false,
    }
}

/// Whether a window's entropy counts as an anomaly.
///
/// Requires a minimum sample size, because entropy is 0.0 both for an empty
/// window and for one where a single client happened to be the only one
/// active. Neither is a flood, and both are indistinguishable from one on the
/// entropy figure alone.
fn entropy_anomaly_fires(h: f64, boundary: f64, packet_count: usize, min_packets: usize) -> bool {
    packet_count >= min_packets && h < boundary
}

/// Warm-up ends when rate and entropy each have enough samples, or once the
/// rate baseline alone has seen `max_windows` so an idle target is not left
/// unmonitored.
fn warmup_in_progress(rate_n: u64, entropy_n: u64, max_windows: u64) -> bool {
    let warm = crate::welford::WARMUP_WINDOWS;
    (rate_n < warm || entropy_n < warm) && rate_n < max_windows
}

/// A window with too few packets has no meaningful entropy, so it must not
/// teach the entropy baseline.
fn entropy_is_observed(packet_count: usize, learn_min_packets: usize) -> bool {
    packet_count >= learn_min_packets
}

/// Print every tuning value in force, and warn about ones set where they
/// would stop detection working.
///
/// Detection tuning fails asymmetrically. Too sensitive announces itself in
/// the log within minutes; too insensitive is silent until an attack lands and
/// nothing fires. Printing the effective values makes a typo visible at
/// startup instead of during an incident.
pub fn log_effective_tuning(cfg: &AnalysisConfig) {
    info!(
        "Analysis: tuning | entropy sigma {}..{} | rate sigma floor {} (or {} of mean) | \
         entropy min packets {} | distributed dominance {} | emergency {}σ | \
         cooldown {} windows | max tracked flows {} | loss correction up to {}x, quarantine above {}",
        cfg.entropy_sigma_floor,
        cfg.entropy_sigma_ceiling,
        cfg.rate_sigma_floor,
        cfg.rate_sigma_floor_ratio,
        cfg.entropy_min_packets,
        cfg.distributed_dominance,
        cfg.emergency_volume_sigma,
        cfg.cooldown_windows,
        cfg.max_tracked_flows,
        cfg.loss_max_correction,
        cfg.loss_quarantine_ratio,
    );

    info!(
        "Analysis: flow state | slots per host {} | idle tolerance {} windows | long lived at {} windows",
        cfg.flow_slots, cfg.flow_idle_windows, cfg.flow_long_age_windows
    );

    // Bounds are advisory. An operator who means it can still pass anything;
    // the point is that a mistake is not silent.
    if cfg.entropy_sigma_floor >= cfg.entropy_sigma_ceiling {
        warn!(
            "Analysis: the entropy sigma floor ({}) is not below its ceiling ({}), \
             so the boundary cannot adapt at all.",
            cfg.entropy_sigma_floor, cfg.entropy_sigma_ceiling
        );
    }
    if cfg.entropy_sigma_ceiling >= 1.0 {
        warn!(
            "Analysis: an entropy sigma ceiling of {} is at or above the full range \
             of normalized entropy, so the entropy alarm will effectively never fire.",
            cfg.entropy_sigma_ceiling
        );
    }
    if cfg.entropy_min_packets > 10_000 {
        warn!(
            "Analysis: --entropy-min-packets is {}, so windows below that size can \
             never raise an entropy anomaly. Check this is what you meant.",
            cfg.entropy_min_packets
        );
    }
    if cfg.k > 10.0 {
        warn!(
            "Analysis: k is {}, which puts both boundaries far from the mean. \
             Detection will be very hard to trip.",
            cfg.k
        );
    }
    if cfg.distributed_dominance >= 1.0 {
        warn!(
            "Analysis: --distributed-dominance is {}, so every entropy only window \
             updates the baseline. That weakens the slow ramp poisoning defence.",
            cfg.distributed_dominance
        );
    }
    if cfg.rate_sigma_floor_ratio >= cfg.rate_sigma_ceiling_ratio {
        warn!(
            "Analysis: --rate-sigma-floor-ratio ({}) is not below \
             --rate-sigma-ceiling-ratio ({}), so raw.max(floor).min(ceiling) resolves \
             in the ceiling's favour and the rate boundary cannot adapt at all.",
            cfg.rate_sigma_floor_ratio, cfg.rate_sigma_ceiling_ratio
        );
    }
}

/// Run the three layer pipeline against `source` indefinitely.
///
/// Returns when a channel source closes. The kernel source never closes, so
/// that arm runs until the process does.
pub fn run_analysis_thread(cfg: AnalysisConfig, mut source: PacketSource) {
    info!(
        "Analysis: thread started | targets={:?} | k={} | α={}",
        cfg.victim_targets, cfg.k, cfg.ewma_alpha
    );

    // The runtime directory lives on tmpfs and is cleared every boot, so it
    // cannot be assumed to exist. Only the mode is set, never ownership.
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::create_dir_all("/run/ddos_stage1").is_ok() {
            let _ = std::fs::set_permissions("/run/ddos_stage1", std::fs::Permissions::from_mode(0o770));
        }
    }

    // Open the CSV training file if --train-csv was passed.
    let mut csv_writer: Option<std::fs::File> = if let Some(ref path) = cfg.train_csv {
        let file_exists = std::path::Path::new(path).exists();
        let header_matches = !file_exists || csv_header_matches(path);
        if !header_matches {
            warn!(
                "Analysis: '{}' has a different column header than this sensor writes. \
                 Training disabled, use a new file.",
                path
            );
        }
        match std::fs::OpenOptions::new().create(true).append(true).open(path) {
            Ok(_) if !header_matches => None,
            Ok(mut f) => {
                if !file_exists || std::fs::metadata(path).map(|m| m.len() == 0).unwrap_or(false) {
                    // Write CSV header only if the file is new or empty.
                    let _ = writeln!(f, "{}", TRAIN_CSV_HEADER);
                }
                info!("Analysis: training mode on, writing CSV to '{}' with label={}", path, cfg.train_label);
                Some(f)
            }
            Err(e) => {
                warn!("Analysis: failed to open train-csv '{}': {e}. Training disabled", path);
                None
            }
        }
    } else {
        None
    };

    // V16: seed for the flow slot hash, drawn once per run.
    let flow_seed = crate::flowstate::random_seed();

    // Keep track of target states per destination IP
    let mut targets_map: HashMap<IpAddr, TargetState> = HashMap::new();

    // A missing, corrupt, or expired baseline is treated as no prior state:
    // the target gets a fresh warm-up.
    let persisted_state = persistence::load(&cfg.baseline_path, cfg.baseline_ttl_secs);
    let mut last_baseline_save = Instant::now();

    // IPC socket to Stage 2 (Python). Connected lazily on first anomaly.
    let mut ipc = IpcSocket::with_path(&cfg.socket_path);

    // Flow counters for the dashboard. The destination is part of the key so
    // the network map can show which host is talking to which.
    let mut flow_counts: HashMap<(IpAddr, IpAddr, u16, u8), u32> = HashMap::new();
    let mut last_flow_write = Instant::now();

    // Live label state for training
    let mut current_train_label = cfg.train_label;
    let mut last_label_check = Instant::now();

    let mut interface_tracker = crate::interface_readings::InterfaceTracker::with_watch(
        cfg.interface_stats.clone(),
        crate::interface_readings::WatchConfig {
            k: cfg.interface_k,
            warmup_readings: cfg.interface_warmup,
            sigma_floor: cfg.rate_sigma_floor,
            sigma_floor_ratio: cfg.rate_sigma_floor_ratio,
            freeze_escape: cfg.max_baseline_freeze_windows.min(u32::MAX as u64) as u32,
        },
    );
    if let Some(p) = &persisted_state {
        interface_tracker.restore_watches(&p.interfaces);
    }
    let mut unusual_interfaces: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut readings_logged: u32 = 0;

    // Main loop. Driven by arriving packets, but also ticks on a timeout so
    // window closes keep happening when no traffic is arriving.
    loop {
        // Per interface readings go out about once a second, ahead of the
        // packet handling below so a stream of packets that all `continue`
        // cannot starve them.
        if !interface_tracker.is_empty() && interface_tracker.due() {
            if let PacketSource::Kernel(ref mut capture) = source {
                capture.sync_interface_stats();
            }
            let readings = interface_tracker.read();
            // Logged at info on every 5th report so the default log level
            // records them without flooding.
            if readings_logged % 5 == 0 {
                log::info!(
                    "Interface readings: {}",
                    readings
                        .iter()
                        .map(|r| format!(
                            "{} {} {:.1} pps ({} packets, loss {})",
                            r.name,
                            if r.direction == Direction::Ingress { "ingress" } else { "egress" },
                            r.rate,
                            r.packets,
                            if r.loss < 0.0 { "unknown".to_string() } else { format!("{:.4}", r.loss) }
                        ))
                        .collect::<Vec<_>>()
                        .join(" | ")
                );
            }
            for r in readings.iter().filter(|r| r.direction == Direction::Ingress) {
                let unusual = r.flags & crate::interface_readings::FLAG_UNUSUAL != 0;
                if unusual && unusual_interfaces.insert(r.name.clone()) {
                    log::warn!(
                        "Interface {} is carrying {:.1} pps, above its own boundary of {:.1} pps (mean {:.1})",
                        r.name, r.rate, r.baseline_boundary, r.baseline_mean
                    );
                } else if !unusual && unusual_interfaces.remove(&r.name) {
                    log::info!("Interface {} is back within its own boundary", r.name);
                }
            }
            readings_logged = readings_logged.wrapping_add(1);
            ipc.send_frame(&crate::interface_readings::encode_report(&readings));
        }

        // Which victims to evaluate for a window close this iteration. A
        // packet implicates only its own destination; a timeout tick has to
        // consider every victim being tracked, since any of them could be
        // sitting on an open window with no traffic to close it.
        let victims_to_check: Vec<IpAddr> = match source {
            // The kernel counted everything already. One drain per tick
            // replaces the per packet loop entirely.
            PacketSource::Kernel(ref mut capture) => {
                std::thread::sleep(WINDOW_TICK);
                capture.log_status_if_due();
                match capture.drain() {
                    Ok(samples) => {
                        for (victim_ip, sample) in samples {
                            // The kernel's EXCLUDED trie already keeps an
                            // excluded host's packets out of every map, this
                            // is a userspace backstop against a stale eBPF
                            // object loaded without that trie populated.
                            if !cfg.is_effectively_protected(&victim_ip) {
                                continue;
                            }
                            for ((src, dst, port, proto), count) in &sample.flows {
                                let key = (*src, *dst, *port, *proto);
                                let at_capacity = flow_counts.len() >= cfg.max_tracked_flows;
                                match flow_counts.get_mut(&key) {
                                    Some(existing) => *existing += *count as u32,
                                    None if !at_capacity => {
                                        flow_counts.insert(key, *count as u32);
                                    }
                                    None => {}
                                }
                            }

                            let target_state =
                                match ensure_target(&mut targets_map, victim_ip, &cfg, &persisted_state) {
                                    Some(t) => t,
                                    None => continue,
                                };

                            for (src_ip, count) in &sample.sources {
                                target_state.entropy.add_packets(*src_ip, *count as u32);
                            }
                            // Sources the kernel summarised in its sketch.
                            target_state.entropy.add_tail(
                                sample.source_tail_packets,
                                sample.source_tail_distinct,
                            );
                            // V7: port entropy and TTL variance, same bulk
                            // add shape as the source entropy above. Both
                            // arrive from the kernel already grouped by
                            // value, so both feed their accumulator once per
                            // distinct value with that value's count, rather
                            // than needing a per packet loop the kernel
                            // backend exists to avoid.
                            for (port, count) in &sample.ports {
                                target_state.port_entropy.add_packets(*port, *count as u32);
                            }
                            for (ttl, count) in &sample.ttls {
                                target_state.welford_ttl.update_batch(*ttl as f64, *count);
                            }
                            for (bucket, count) in &sample.fingerprints {
                                target_state.fingerprint_entropy.add_packets(*bucket, *count as u32);
                            }
                            // V16: the kernel already reduced each flow to a
                            // slot, so the table only marks the active ones.
                            let table = target_state.flow_table.get_or_insert_with(|| {
                                crate::flowstate::FlowTable::new(cfg.flow_slots as usize)
                            });
                            for slot in sample.flow_slots.keys() {
                                table.mark(*slot as usize);
                            }
                            target_state.tcp_syn_count += sample.tcp_syn as u32;
                            target_state.tcp_teardown_count += sample.tcp_teardown as u32;
                            target_state.kernel_counted += sample.ingress_packets;
                            // The sketched tail was seen too: it is a summary, not
                            // packet loss, so the loss figure must not count it.
                            target_state.kernel_seen +=
                                sample.sources.values().sum::<u64>() + sample.source_tail_packets;
                            target_state.window_packet_count += sample.ingress_packets as usize;
                            target_state.egress_packet_count += sample.egress_packets;
                            target_state.tcp_count += sample.tcp as u32;
                            target_state.udp_count += sample.udp as u32;
                            target_state.icmp_count += sample.icmp as u32;
                            target_state.sctp_count += sample.sctp as u32;
                            target_state.gre_count += sample.gre as u32;
                            target_state.esp_count += sample.esp as u32;
                        }
                    }
                    Err(e) => warn!("Analysis: could not read the kernel maps: {e}"),
                }
                targets_map.keys().copied().collect()
            }

            PacketSource::Channel(ref rx) => match rx.recv_timeout(WINDOW_TICK) {
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => targets_map.keys().copied().collect(),
            Ok(meta) => {
                // Track specific flow for web telemetry
                let proto_num = match meta.protocol {
                    Protocol::Tcp => 6,
                    Protocol::Udp => 17,
                    Protocol::Icmp => 1,
                    Protocol::Sctp => 132,
                    Protocol::Gre => 47,
                    Protocol::Esp => 50,
                    Protocol::Other => 0,
                };
                // Flow telemetry is ingress-only. Counting the egress copy of the
                // same conversation would double every flow's rate.
                if meta.direction == Direction::Ingress {
                    let key = (meta.src_ip, meta.dst_ip, meta.dst_port, proto_num);
                    let at_capacity = flow_counts.len() >= cfg.max_tracked_flows;
                    match flow_counts.get_mut(&key) {
                        Some(count) => *count += 1,
                        None if !at_capacity => {
                            flow_counts.insert(key, 1);
                        }
                        // At capacity. Detection is unaffected; entropy and
                        // the Welford baselines are fed separately below.
                        None => {}
                    }
                }

                // Check if destination IP is one of our victim targets, and
                // not one carved back out via --exclude-ips (most often the
                // gateway's own address falling inside --victim-subnet).
                if !cfg.is_effectively_protected(&meta.dst_ip) {
                    continue;
                }

                let target_state =
                    match ensure_target(&mut targets_map, meta.dst_ip, &cfg, &persisted_state) {
                        Some(t) => t,
                        None => continue,
                    };

                // Egress packets only answer how much got through. Keeping
                // them out of the statistics stops past mitigation from
                // shaping future decisions.
                if meta.direction == Direction::Egress {
                    target_state.egress_packet_count += 1;
                    continue;
                }

                // Layer 1: per packet.
                target_state.entropy.add_packet(meta.src_ip);
                target_state.window_packet_count += 1;

                // V7: port entropy, TTL variance, TCP fingerprint diversity.
                target_state.port_entropy.add_packet(meta.source_port);
                target_state.welford_ttl.update(meta.ttl as f64);
                if let Some(bucket) = meta.fingerprint_bucket {
                    target_state.fingerprint_entropy.add_packet(bucket);
                }

                // V16: flow state. The slot is the same hash the kernel
                // program computes.
                let slot = crate::flowstate::slot_of(
                    &meta.dst_ip, &meta.src_ip, meta.source_port, meta.dst_port,
                    proto_num, flow_seed, cfg.flow_slots,
                );
                target_state
                    .flow_table
                    .get_or_insert_with(|| crate::flowstate::FlowTable::new(cfg.flow_slots as usize))
                    .mark(slot);
                match meta.tcp_state {
                    ddos_stage1_common::TCP_STATE_SYN => target_state.tcp_syn_count += 1,
                    ddos_stage1_common::TCP_STATE_TEARDOWN => target_state.tcp_teardown_count += 1,
                    _ => {}
                }

                // Increment the Layer 4 protocol counter for the current window.
                match meta.protocol {
                    Protocol::Tcp  => target_state.tcp_count  += 1,
                    Protocol::Udp  => target_state.udp_count  += 1,
                    Protocol::Icmp => target_state.icmp_count += 1,
                    Protocol::Sctp => target_state.sctp_count += 1,
                    Protocol::Gre  => target_state.gre_count  += 1,
                    Protocol::Esp  => target_state.esp_count  += 1,
                    Protocol::Other => {}
                }

                vec![meta.dst_ip]
            }
            },
        };

        for victim_ip in victims_to_check {
            let target_state = match targets_map.get_mut(&victim_ip) {
                Some(t) => t,
                None => continue,
            };

            // Layer 2: close the window.
            // Closes on 0.5s and 20 packets, or on 1.0s regardless. The
            // packet condition stops a flood producing hundreds of windows a
            // second; the time cap keeps telemetry flowing when traffic is
            // light.
            let now_instant = Instant::now();
            let window_elapsed = now_instant.duration_since(target_state.last_window_close).as_secs_f64();
            let packet_count = target_state.entropy.packet_count();

            let should_close = (window_elapsed >= 0.5 && packet_count >= MIN_PACKETS_TO_CLOSE)
                            || (window_elapsed >= 1.0);

            if !should_close {
                continue;
            }

            target_state.window_id += 1;
            target_state.last_window_close = now_instant;

            // Rate = actual accumulated packets / measured wall-clock elapsed time.
            // Uses the real packet count and duration, not a fixed window size.
            let window_rate = if window_elapsed > 0.0 {
                packet_count as f64 / window_elapsed
            } else {
                0.0
            };

            // V5: what actually reached the victim this window, and the share of
            // arriving traffic that never made it. Both are -1.0 when no egress
            // sensor is configured, so Stage 2 can tell "unknown" apart from a
            // real 0% drop rate. The ratio is clamped because the two sides are
            // measured independently: a packet can cross the egress boundary
            // just after the ingress window closed, which would otherwise
            // produce a small negative drop.
            let (egress_rate, drop_ratio) = if cfg.egress_enabled {
                let e_rate = if window_elapsed > 0.0 {
                    target_state.egress_packet_count as f64 / window_elapsed
                } else {
                    0.0
                };
                let ratio = if window_rate > 0.0 {
                    (1.0 - (e_rate / window_rate)).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                (e_rate, ratio)
            } else {
                (-1.0, -1.0)
            };
            target_state.egress_packet_count = 0;

            // Packets lost on the receive path this window. The kernel backend
            // counts every packet but can miss a source when its histogram is
            // full; libpcap reports the kernel's own drops.
            let loss = if target_state.kernel_counted > 0 {
                crate::loss::shortfall_ratio(target_state.kernel_counted, target_state.kernel_seen)
            } else {
                let now_totals = cfg.loss_monitor.snapshot();
                crate::loss::loss_ratio(target_state.loss_snapshot, now_totals)
            };
            target_state.kernel_counted = 0;
            target_state.kernel_seen = 0;
            target_state.loss_snapshot = cfg.loss_monitor.snapshot();
            let lossy = crate::loss::is_lossy(loss, cfg.loss_quarantine_ratio);
            let window_rate = crate::loss::corrected_rate(window_rate, loss, cfg.loss_max_correction);


            // Asymmetric decay: 
            // 1. Cliff-drop decay: If we detect a precipitous drop in raw rate (<10% of EWMA)
            //    AND we are not in active cooldown (cooldown_counter == 0), use alpha = 0.8
            //    to instantly flush the rate history (e.g. after a firewall block).
            // 2. Otherwise, if the raw rate is decreasing or we are in a cooldown recovery window,
            //    use a moderately fast alpha (0.5).
            // 3. Otherwise, use the standard configured alpha to avoid reacting to single transient spikes.
            let active_alpha = if window_rate < 0.1 * target_state.ewma.snapshot() && target_state.cooldown_counter == 0 {
                0.8f64.max(cfg.ewma_alpha)
            } else if window_rate < target_state.ewma.snapshot() || target_state.cooldown_counter > 0 {
                0.5f64.max(cfg.ewma_alpha)
            } else {
                cfg.ewma_alpha
            };
            target_state.ewma.update_rate_with_alpha(window_rate, active_alpha);

            // Compute Normalized Shannon Entropy scalar h from the current window's
            // address distribution, normalized to [0.0, 1.0].
            // This call clears the internal HashMap and resets the packet counter.
            let busiest_source = target_state.entropy.busiest();
            if target_state.entropy.overflowed() {
                log::debug!(
                    "Analysis [victim={}]: sources passed the exact table, the rest is summarised by the sketch.",
                    victim_ip
                );
            }
            let h = target_state.entropy.compute_and_reset();

            // V7: source port entropy and TCP fingerprint diversity, same
            // shape as h above, over a different window. TTL variance reads
            // and then clears separately: WelfordAccumulator has no
            // combined compute-and-reset, so its reset sits with the other
            // per-window accumulators below.
            let source_port_entropy = target_state.port_entropy.compute_and_reset();
            let fingerprint_diversity = target_state.fingerprint_entropy.compute_and_reset();
            let ttl_variance = target_state.welford_ttl.variance().unwrap_or(0.0);

            // Read the current EWMA rate as a snapshot scalar r.
            // The rate is not reset: it carries memory across windows.
            let r = target_state.ewma.snapshot();

            // Compute the dominant-IP ratio: fraction of packets from the busiest IP.
            let (dominant_ip, dominant_count) = busiest_source
                .unwrap_or((std::net::IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)), 0));
            let dominant_ip_ratio = if packet_count > 0 {
                dominant_count as f64 / packet_count as f64
            } else {
                0.0
            };

            // Compute proto_ratio: fraction of window packets that were TCP.
            // A UDP or ICMP flood pushes this toward 0.0.
            let total_tracked = (target_state.tcp_count + target_state.udp_count + target_state.icmp_count) as f64;
            let proto_ratio = if total_tracked > 0.0 {
                target_state.tcp_count as f64 / total_tracked
            } else {
                0.0
            };

            // V16: connection state ratios and the flow table's window values.
            let tcp_total = target_state.tcp_count.max(1) as f64;
            let syn_ratio = if target_state.tcp_count > 0 {
                (target_state.tcp_syn_count as f64 / tcp_total).min(1.0)
            } else {
                0.0
            };
            let teardown_ratio = if target_state.tcp_count > 0 {
                (target_state.tcp_teardown_count as f64 / tcp_total).min(1.0)
            } else {
                0.0
            };
            let flow_window = match target_state.flow_table.as_mut() {
                Some(table) => table.close_window(
                    target_state.window_packet_count as u64,
                    cfg.flow_idle_windows,
                    cfg.flow_long_age_windows,
                ),
                None => crate::flowstate::FlowWindow::default(),
            };
            target_state.tcp_syn_count = 0;
            target_state.tcp_teardown_count = 0;

            let total_packets = target_state.window_packet_count.max(1) as f64;
            let proto_tcp = target_state.tcp_count as f64 / total_packets;
            let proto_udp = target_state.udp_count as f64 / total_packets;
            let proto_icmp = target_state.icmp_count as f64 / total_packets;
            let proto_sctp = target_state.sctp_count as f64 / total_packets;
            let proto_gre = target_state.gre_count as f64 / total_packets;
            let proto_esp = target_state.esp_count as f64 / total_packets;

            // Wall-clock timestamp of this window close (seconds since UNIX epoch).
            // Used by Stage 2 for time-based analysis and logging.
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64();

            // Write active flows periodically to JSON for dashboard (every 10s)
            if now_instant.duration_since(last_flow_write).as_secs_f64() >= 10.0 {
                write_active_flows(&flow_counts, timestamp);
                flow_counts.clear();
                last_flow_write = now_instant;
            }

            // The label file sits in a root owned directory so a local
            // account cannot flip it mid capture and poison the dataset.
            if now_instant.duration_since(last_label_check).as_secs_f64() >= 1.0 {
                if let Ok(content) = std::fs::read_to_string("/run/ddos_stage1/train_label")
                    && let Ok(parsed) = content.trim().parse::<u8>()
                    && parsed != current_train_label
                {
                    info!("Analysis: Live label switch triggered via /run/ddos_stage1/train_label. Changed from {} to {}", current_train_label, parsed);
                    current_train_label = parsed;
                }
                last_label_check = now_instant;
            }

            // Reset all per-window accumulators for the next window.
            // V7: TTL variance is a per-window shape descriptor, not a
            // cross-window baseline like welford_rate/welford_entropy
            // below, so it resets here rather than persisting.
            target_state.welford_ttl.reset();
            target_state.window_packet_count = 0;
            target_state.tcp_count  = 0;
            target_state.udp_count  = 0;
            target_state.icmp_count = 0;
            target_state.sctp_count = 0;
            target_state.gre_count  = 0;
            target_state.esp_count  = 0;

            // Layer 3: evaluate and update the baseline.

            // Nothing is evaluated during warm-up, because the
            // mean and variance are too noisy on a small sample to be trustworthy.
            let entropy_observed = entropy_is_observed(packet_count, cfg.entropy_learn_min_packets);
            if warmup_in_progress(
                target_state.welford_rate.n,
                target_state.welford_entropy.n,
                cfg.warmup_max_windows,
            ) {
                // During warm-up, always update the rate trackers. Entropy
                // learns only from windows that carried enough packets.
                target_state.welford_rate.update(r);
                target_state.slow_welford_rate.update(r);
                if entropy_observed {
                    target_state.welford_entropy.update(h);
                    target_state.slow_welford_entropy.update(h);
                }

                info!(
                    "Analysis [victim={}]: warm-up window {}/{} | r={r:.1} pps | h={h:.3} bits",
                    victim_ip, target_state.welford_rate.n, crate::welford::WARMUP_WINDOWS
                );

                // Send warmup telemetry updates so that the dashboard updates immediately!
                let fv = FeatureVector {
                    entropy:     h,
                    ewma_rate:   r,
                    mean_h:      target_state.welford_entropy.mean,
                    mean_r:      target_state.welford_rate.mean,
                    sigma_h:     target_state.welford_entropy.std_dev(),
                    sigma_r:     target_state.welford_rate.std_dev(),
                    proto_ratio,
                    dominant_ip_ratio,
                    timestamp,
                    proto_tcp,
                    proto_udp,
                    proto_icmp,
                    proto_sctp,
                    proto_gre,
                    proto_esp,
                    k_multiplier: cfg.k, // no cooldown/entropy scaling applies during warm-up
                    cooldown_counter: target_state.cooldown_counter as f64,
                    egress_rate,
                    drop_ratio,
                    source_port_entropy,
                    ttl_variance,
                    fingerprint_diversity,
                    loss_ratio: loss,
                    syn_ratio,
                    teardown_ratio,
                    flow_count: flow_window.flow_count,
                    flow_density: flow_window.flow_density,
                    flow_persistence: flow_window.persistence,
                    flow_long_lived_share: flow_window.long_lived_share,
                    is_warmup: 1.0,
                    dominant_ip: IpAddr::V4(std::net::Ipv4Addr::new(0, 0, 0, 0)), // No dominant IP during warmup
                    victim_ip,
                };
                // The IPC layer reports the connection going down and coming
                // back. Repeating it here would be one line per window.
                if !ipc.send(&fv) {
                    log::debug!("Analysis [victim={victim_ip}]: warm-up window not delivered");
                }

                // Training capture does not write warm-up windows to the
                // CSV. sigma_r/sigma_h here are the raw, unclamped Welford
                // std_dev, not the floored values every post-warmup row
                // gets at the write below: a warm-up row can read arbitrarily
                // below --rate-sigma-floor/--entropy-sigma-floor, a range
                // live production traffic can never produce once warmed up,
                // so mixing the two into one column silently trains on data
                // the deployed sensor cannot generate.
                continue;
            }

            // V11: unconditional, unlike the fast accumulators below, which
            // freeze while a window is flagged. This one has to keep moving
            // through an attack to be any use as the slow side of the gap
            // check further down.
            target_state.slow_welford_rate.update(r);
            if entropy_observed {
                target_state.slow_welford_entropy.update(h);
            }

            if !target_state.warmup_completed_logged {
                info!("Analysis [victim={}]: warm-up complete! Active monitoring started.", victim_ip);
                if cfg.train_csv.is_some() {
                    info!("Analysis [victim={}]: training mode active, appending rows to the CSV.", victim_ip);
                }
                target_state.warmup_completed_logged = true;
            }

            let raw_sigma_r = target_state.welford_rate.std_dev();
            let raw_sigma_h = target_state.welford_entropy.std_dev();

            // Bounded so the boundary can neither collapse onto the mean nor
            // drift so wide that nothing ever trips it.
            let ceiling_r = (cfg.rate_sigma_ceiling_ratio * target_state.welford_rate.mean)
                .max(cfg.rate_sigma_ceiling_floor);
            let floor_r = scaled_rate_floor(&cfg, target_state.welford_rate.mean);
            let sigma_r = raw_sigma_r.max(floor_r).min(ceiling_r);
            let sigma_h = raw_sigma_h.clamp(cfg.entropy_sigma_floor, cfg.entropy_sigma_ceiling);

            // Cooldown reduces k, floored at 1.0, so a target stays easier to
            // re-detect right after a resolved anomaly.
            let base_k = if target_state.cooldown_counter > 0 {
                (cfg.k * cfg.cooldown_k_factor).max(1.0)
            } else {
                cfg.k
            };

            let mean_h = target_state.welford_entropy.mean;
            let rate_k = scaled_rate_k(&cfg, base_k, r, target_state.welford_rate.mean, sigma_r, h, mean_h);
            let entropy_k = base_k;

            let rate_boundary    = target_state.welford_rate.mean + rate_k * sigma_r;
            let entropy_boundary = target_state.welford_entropy.mean - entropy_k * sigma_h;

            let mut anomaly_flags: u8 = 0;
            if r > rate_boundary {
                anomaly_flags |= FLAG_RATE_ANOMALY;
            }
            if !lossy && entropy_anomaly_fires(h, entropy_boundary, packet_count, cfg.entropy_min_packets) {
                anomaly_flags |= FLAG_ENTROPY_ANOMALY;
            }

            // Recomputed against cfg.k rather than the cooldown-tightened
            // base_k, so a minor fluctuation cannot keep refilling its own
            // cooldown window.
            let real_rate_k = scaled_rate_k(&cfg, cfg.k, r, target_state.welford_rate.mean, sigma_r, h, mean_h);
            let real_rate_boundary = target_state.welford_rate.mean + real_rate_k * sigma_r;
            let real_entropy_boundary = target_state.welford_entropy.mean - cfg.k * sigma_h;
            let is_real_anomaly = r > real_rate_boundary
                || (!lossy && entropy_anomaly_fires(h, real_entropy_boundary, packet_count, cfg.entropy_min_packets));

            // Named because the baseline snapshot below reuses the same
            // condition. A save must never capture mid attack state.
            let naturally_clean = window_is_clean(
                anomaly_flags,
                target_state.cooldown_counter,
                dominant_ip_ratio,
                cfg.distributed_dominance,
                r,
                target_state.welford_rate.mean + sigma_r,
            );

            let was_frozen = target_state.consecutive_frozen_windows;
            let (consecutive_frozen_windows, is_clean_from_freeze_escape) = apply_freeze_escape(
                naturally_clean,
                target_state.consecutive_frozen_windows,
                cfg.max_baseline_freeze_windows,
            );
            target_state.consecutive_frozen_windows = consecutive_frozen_windows;

            // V11: a second, independent path to the same "treat this
            // window as clean" decision, usually reached sooner than the
            // freeze-escape cap above. See `fast_slow_gap_within_tolerance`
            // and `apply_drift_confirmation`.
            let gap_within_tolerance = fast_slow_gap_within_tolerance(
                target_state.welford_rate.mean,
                target_state.slow_welford_rate.mean,
                cfg.drift_gap_tolerance,
            );
            let was_drift_candidate = target_state.consecutive_drift_candidate_windows;
            let (consecutive_drift_candidate_windows, drift_confirmed) = apply_drift_confirmation(
                naturally_clean,
                gap_within_tolerance,
                target_state.consecutive_drift_candidate_windows,
                cfg.drift_confirm_windows,
            );
            target_state.consecutive_drift_candidate_windows = consecutive_drift_candidate_windows;

            if drift_confirmed {
                info!(
                    "Analysis [victim={}]: fast and slow rate readings agreed within {:.0}% for {} \
                     consecutive windows; treating this as traffic drift rather than an attack spike.",
                    victim_ip, cfg.drift_gap_tolerance * 100.0, was_drift_candidate + 1
                );
            }

            let is_clean_window = (is_clean_from_freeze_escape || drift_confirmed) && !lossy;

            // A window that is clean only because it just escaped a freeze,
            // not because it looked ordinary on its own merits, is exactly
            // the sample the outlier checks below would otherwise reject:
            // it deviates from the stale, pre-freeze mean and sigma by a
            // huge margin almost by definition, since that gap is the
            // reason the freeze happened at all. Rejecting it as an
            // outlier would fire the escape's own warning while silently
            // leaving Welford exactly as frozen as before, which is what
            // the first version of this fix actually did: the warning
            // logged, the update never ran, and `sigma_r` never moved.
            // Confirmed on the VM on 2026-08-30 before this line existed:
            // the escape fired ten times across a real DDoS-shaped session
            // and `sigma_r` still read the floor on every single row.
            let escaped_freeze = is_clean_window && !naturally_clean;

            // Only the cap path gets this specific warning; the drift path
            // already logged its own reason above, and both set
            // `escaped_freeze` the same way for the outlier-exception logic
            // below.
            if is_clean_from_freeze_escape && !naturally_clean {
                warn!(
                    "Analysis [victim={}]: baseline was frozen for {} consecutive windows, \
                     past the configured cap ({}); accepting current traffic as the new baseline.",
                    victim_ip, was_frozen + 1, cfg.max_baseline_freeze_windows
                );
            }
            if is_clean_window {
                let is_rate_outlier = !escaped_freeze
                    && sigma_r > 0.0
                    && (r - target_state.welford_rate.mean).abs() > cfg.outlier_sigma * sigma_r;
                // Scaled off the target's own peacetime reference, mirroring
                // `ceiling_r` above: a flat cap is either meaningless for a
                // quiet target or capped a busy target's real growth as if
                // it were an attack. `unwrap_or(0.0)` resolves to the floor
                // alone before a target has a peacetime reference yet.
                let rate_mean_cap = (cfg.rate_mean_cap_ratio
                    * target_state.peacetime_rate_ref.unwrap_or(0.0))
                .max(cfg.rate_mean_cap_floor);
                if !is_rate_outlier && target_state.welford_rate.mean < rate_mean_cap {
                    target_state.welford_rate.update(r);
                }

                let is_entropy_outlier = !escaped_freeze
                    && target_state.welford_entropy.is_warm()
                    && sigma_h > 0.0
                    && (h - target_state.welford_entropy.mean).abs() > cfg.outlier_sigma * sigma_h;
                if !is_entropy_outlier && entropy_observed {
                    target_state.welford_entropy.update(h);
                }

                // A very slow average, used below to notice the baseline
                // drifting somewhere it should not. Seeded from the mean it
                // will be compared against: seeding from one window instead
                // disagrees with a two hundred sample mean immediately and
                // reports ordinary variation as drift.
                let mean_rate_now = target_state.welford_rate.mean;
                let mean_entropy_now = target_state.welford_entropy.mean;
                let w = cfg.peacetime_ewma_weight;

                let rate_ref = target_state.peacetime_rate_ref.get_or_insert(mean_rate_now);
                *rate_ref = w * r + (1.0 - w) * (*rate_ref);

                let entropy_ref = target_state
                    .peacetime_entropy_ref
                    .get_or_insert(mean_entropy_now);
                if entropy_observed {
                    *entropy_ref = w * h + (1.0 - w) * (*entropy_ref);
                }

                // Revert the running mean if it has drifted away from the
                // slow reference, which is what a poisoning attempt looks like.
                if baseline_has_drifted(target_state.welford_rate.mean, *rate_ref) {
                    warn!(
                        "Analysis [victim={}]: baseline poisoning suspected, mean rate ({:.2}) deviated >{:.0}% from the peacetime reference ({:.2}); reverting.",
                        victim_ip, target_state.welford_rate.mean, MAX_BASELINE_DRIFT * 100.0, *rate_ref
                    );
                    target_state.welford_rate.mean = *rate_ref;
                }
            }

            // A real anomaly (re)starts the cooldown window; otherwise it
            // counts down.
            if is_real_anomaly {
                target_state.cooldown_counter = cfg.cooldown_windows as usize;
            } else if target_state.cooldown_counter > 0 {
                target_state.cooldown_counter -= 1;
            }

            // Log the current window summary at debug level.
            log::debug!(
                "Window #{}[victim={}]: r={r:.2} pps | h={h:.4} bits | loss={loss:.3} | \
                 μ_r={:.2} σ_r={:.2} (active={:.2}) | μ_h={:.4} σ_h={:.4} (active={:.4}) | cooldown={}",
                target_state.window_id, victim_ip,
                target_state.welford_rate.mean, raw_sigma_r, sigma_r,
                target_state.welford_entropy.mean, raw_sigma_h, sigma_h,
                target_state.cooldown_counter
            );

            // Signal Stage 2 on an anomaly, or on the heartbeat so a quiet
            // target keeps reporting.
            let is_heartbeat = (timestamp - target_state.last_sent_time) >= HEARTBEAT_SECS;
            if anomaly_flags != 0 || is_heartbeat {
                if anomaly_flags != 0 {
                    warn!(
                        "ANOMALY window {} [victim={}] | flags={:#04x} | r={:.1} (boundary={:.1}) | \
                         h={:.4} (boundary={:.4}) | proto_ratio={:.3} | dom_ratio={:.3} | dominant_ip={}",
                        target_state.window_id, victim_ip, anomaly_flags, r, rate_boundary, h, entropy_boundary,
                        proto_ratio, dominant_ip_ratio, dominant_ip
                    );
                } else {
                    log::debug!("Window #{}[victim={}]: HEARTBEAT | r={r:.1} | h={h:.4}", target_state.window_id, victim_ip);
                }

                let fv = FeatureVector {
                    entropy:     h,
                    ewma_rate:   r,
                    mean_h:      target_state.welford_entropy.mean,
                    mean_r:      target_state.welford_rate.mean,
                    sigma_h,
                    sigma_r,
                    proto_ratio,
                    dominant_ip_ratio,
                    timestamp,
                    proto_tcp,
                    proto_udp,
                    proto_icmp,
                    proto_sctp,
                    proto_gre,
                    proto_esp,
                    k_multiplier: base_k,
                    cooldown_counter: target_state.cooldown_counter as f64,
                    egress_rate,
                    drop_ratio,
                    source_port_entropy,
                    ttl_variance,
                    fingerprint_diversity,
                    loss_ratio: loss,
                    syn_ratio,
                    teardown_ratio,
                    flow_count: flow_window.flow_count,
                    flow_density: flow_window.flow_density,
                    flow_persistence: flow_window.persistence,
                    flow_long_lived_share: flow_window.long_lived_share,
                    is_warmup: 0.0,
                    dominant_ip,
                    victim_ip,
                };

                if ipc.send(&fv) {
                    target_state.last_sent_time = timestamp;
                } else {
                    // See the warm-up send above: the IPC layer owns reporting
                    // that Stage 2 is unreachable.
                    log::debug!(
                        "Analysis: window #{} [victim={victim_ip}] not delivered",
                        target_state.window_id
                    );
                }
            } else {
                // Nothing to report.
                log::debug!("Window #{}[victim={}]: NORMAL | r={r:.1} | h={h:.4}", target_state.window_id, victim_ip);
            }

            // Training mode: append this window to the CSV regardless of anomaly.
            if let Some(ref mut f) = csv_writer
                && train_row_wanted(current_train_label)
            {
                let _ = writeln!(
                    f,
                    "{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.3},\
                     {:.6},{:.6},{:.3},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{}",
                    h, r,
                    target_state.welford_entropy.mean, target_state.welford_rate.mean,
                    sigma_h, sigma_r,
                    proto_ratio, dominant_ip_ratio,
                    source_port_entropy, ttl_variance, fingerprint_diversity,
                    timestamp,
                    syn_ratio, teardown_ratio, flow_window.flow_count,
                    flow_window.flow_density, flow_window.persistence,
                    flow_window.long_lived_share,
                    proto_tcp, proto_udp, proto_icmp, proto_sctp, proto_gre, proto_esp,
                    current_train_label
                );
            }

            // V4: periodically persist ALL targets' baselines, but only when
            // triggered from a clean window (is_clean_window, captured above):
            // the same gate that decides whether to feed Welford live. That
            // guarantees the file on disk can never be a mid-attack snapshot.
            // Rate-limited to SAVE_INTERVAL_SECS regardless of how many clean
            // windows close in between, to bound both disk I/O and how much
            // state an unannounced power loss could ever cost (worst case: the
            // last SAVE_INTERVAL_SECS of drift, never the baseline itself).
            // At the end of the loop body because snapshotting every target
            // needs to borrow the map, which cannot happen while the mutable
            // borrow above is still live.
            if is_clean_window && last_baseline_save.elapsed().as_secs_f64() >= persistence::SAVE_INTERVAL_SECS {
                let mut snapshot = PersistedState::new();
                for (ip, state) in targets_map.iter() {
                    snapshot.victims.insert(ip.to_string(), state.to_persisted());
                }
                snapshot.interfaces = interface_tracker.export_watches();
                persistence::save(&cfg.baseline_path, &snapshot);
                last_baseline_save = Instant::now();
            }
            }
        }

    // The channel closed, so capture has exited.
    info!("Analysis: channel closed. processed windows total. Exiting.");
}

/// Write the active flows atomically. The directory is root owned, so a
/// local account cannot feed the dashboard fabricated flows.
fn write_active_flows(flow_counts: &HashMap<(IpAddr, IpAddr, u16, u8), u32>, timestamp: f64) {
    // Sort flows by packet count descending
    let mut flows: Vec<_> = flow_counts.iter().collect();
    flows.sort_by(|a, b| b.1.cmp(a.1));

    // Every tracked flow is reported; the map is already bounded by
    // cfg.max_tracked_flows. Sorted busiest-first so the dashboard leads with
    // the flows that matter.
    let all_flows = flows.into_iter();

    let mut json = String::new();
    json.push_str("{\n  \"timestamp\": ");
    json.push_str(&timestamp.to_string());
    json.push_str(",\n  \"active_ips\": [\n");

    let mut first = true;
    for (key, count_ref) in all_flows {
        let (src_ip, dst_ip, port, proto) = *key;
        let count = *count_ref;
        if !first {
            json.push_str(",\n");
        }
        first = false;

        let proto_str = match proto {
            6 => "TCP",
            17 => "UDP",
            1 => "ICMP",
            _ => "OTHER",
        };

        // Calculate rate over 10 seconds (count / 10.0)
        let rate = count as f64 / 10.0;

        json.push_str(&format!(
            "    {{\"ip\": \"{}\", \"dst\": \"{}\", \"port\": {}, \"proto\": \"{}\", \"rate\": {:.1}}}",
            src_ip, dst_ip, port, proto_str, rate
        ));
    }
    json.push_str("\n  ]\n}");
    
    // Write atomically
    let tmp_path = "/run/ddos_stage1/active_flows.tmp";
    let final_path = "/run/ddos_stage1/active_flows.json";
    if let Ok(mut file) = std::fs::File::create(tmp_path) {
        use std::io::Write;
        if file.write_all(json.as_bytes()).is_ok() {
            let _ = std::fs::rename(tmp_path, final_path);
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_skip_label_writes_no_training_row_and_every_other_label_does() {
        assert!(!train_row_wanted(SKIP_TRAIN_LABEL));
        for label in [0u8, 1, 2, 254] {
            assert!(train_row_wanted(label), "{label}");
        }
    }

    #[test]
    fn the_training_header_ends_with_the_label_after_the_flow_and_protocol_columns() {
        let cols: Vec<&str> = TRAIN_CSV_HEADER.split(',').collect();
        assert_eq!(cols.len(), 25);
        assert_eq!(cols[12], "syn_ratio");
        assert_eq!(cols[17], "flow_long_lived_share");
        assert_eq!(cols[18], "proto_tcp");
        assert_eq!(cols[23], "proto_esp");
        assert_eq!(cols[24], "label");
    }

    #[test]
    fn a_training_file_with_an_older_header_is_not_appended_to() {
        let dir = std::env::temp_dir().join(format!("flod_hdr_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old.csv");
        std::fs::write(&old, "entropy,label\n1,0\n").unwrap();
        assert!(!csv_header_matches(old.to_str().unwrap()));
        let current = dir.join("new.csv");
        std::fs::write(&current, format!("{TRAIN_CSV_HEADER}\n")).unwrap();
        assert!(csv_header_matches(current.to_str().unwrap()));
        let _ = std::fs::remove_dir_all(&dir);
    }
    use crate::capture::{Direction, PacketMeta, Protocol};
    use crate::ipc::FEATURE_VECTOR_BYTES;
    // Production code reads these from AnalysisConfig; only the tests need the
    // defaults themselves.
    use crate::state::{
        DEFAULT_DISTRIBUTED_DOMINANCE, DEFAULT_ENTROPY_LEARN_MIN_PACKETS, DEFAULT_ENTROPY_MIN_PACKETS,
        DEFAULT_WARMUP_MAX_WINDOWS,
        DEFAULT_ENTROPY_SIGMA_CEILING, DEFAULT_ENTROPY_SIGMA_FLOOR,
    };
    use crossbeam_channel::bounded;
    use std::io::Read;
    use std::net::Ipv4Addr;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn a_baseline_matching_its_reference_has_not_drifted() {
        assert!(!baseline_has_drifted(100.0, 100.0));
        assert!(!baseline_has_drifted(120.0, 100.0));
    }

    #[test]
    fn a_baseline_far_from_its_reference_has_drifted() {
        assert!(baseline_has_drifted(200.0, 100.0));
        assert!(baseline_has_drifted(40.0, 100.0));
    }

    #[test]
    fn an_unset_reference_never_reports_drift() {
        // Division by zero would otherwise make this fire on every window.
        assert!(!baseline_has_drifted(50.0, 0.0));
    }

    #[test]
    fn seeding_the_reference_from_the_mean_reports_no_immediate_drift() {
        // The reference used to be seeded from a single window. A quiet
        // moment right after warm-up then set it far below a mean built from
        // two hundred windows, and ordinary variation was reported as
        // poisoning. Seeding from the mean starts them in agreement.
        let learned_mean = 18.32;
        let one_quiet_window = 8.50;

        assert!(baseline_has_drifted(learned_mean, one_quiet_window));
        assert!(!baseline_has_drifted(learned_mean, learned_mean));
    }

    #[test]
    fn a_flagged_window_normally_freezes_the_baseline() {
        // The poisoning defence: a slow ramp attacker must not be able to
        // teach the sensor that their flood is normal.
        assert!(!window_is_clean(FLAG_RATE_ANOMALY, 0, 0.1, DEFAULT_DISTRIBUTED_DOMINANCE, 10.0, 100.0));
        assert!(!window_is_clean(
            FLAG_RATE_ANOMALY | FLAG_ENTROPY_ANOMALY,
            0,
            0.1,
            DEFAULT_DISTRIBUTED_DOMINANCE,
            10.0,
            100.0
        ));
    }

    #[test]
    fn a_naturally_clean_window_resets_the_freeze_counter() {
        let (counter, is_clean) = apply_freeze_escape(true, 87, 400);
        assert_eq!(counter, 0);
        assert!(is_clean);
    }

    #[test]
    fn a_frozen_window_under_the_cap_stays_frozen_and_counts_up() {
        let (counter, is_clean) = apply_freeze_escape(false, 5, 400);
        assert_eq!(counter, 6);
        assert!(!is_clean);
    }

    #[test]
    fn a_frozen_window_exactly_at_the_cap_still_stays_frozen() {
        // The bound is "past the cap", not "at it": a target configured
        // for 400 windows gets the full 400, not 399.
        let (counter, is_clean) = apply_freeze_escape(false, 399, 400);
        assert_eq!(counter, 400);
        assert!(!is_clean);
    }

    #[test]
    fn a_frozen_window_past_the_cap_is_accepted_as_the_new_baseline() {
        let (counter, is_clean) = apply_freeze_escape(false, 400, 400);
        assert_eq!(counter, 0);
        assert!(is_clean);
    }

    #[test]
    fn sustained_growth_escapes_the_freeze_at_exactly_the_configured_bound() {
        // Simulates a target whose rate keeps climbing past its stale
        // boundary for longer than any real poisoning attempt this defence
        // is meant to catch: this is the actual bug this escape hatch
        // fixes, reproduced with a small cap instead of the real one so
        // the test does not need hundreds of iterations.
        let cap = 5;
        let mut counter = 0u64;
        let mut escaped_at = None;
        for window in 1..=(cap + 2) {
            let (new_counter, is_clean) = apply_freeze_escape(false, counter, cap);
            counter = new_counter;
            if is_clean {
                escaped_at = Some(window);
                break;
            }
        }
        assert_eq!(escaped_at, Some(cap + 1));
    }

    #[test]
    fn an_attacker_cannot_shorten_the_freeze_by_alternating_clean_and_flagged_windows() {
        // A window that is naturally clean resets the counter to zero, so
        // flickering between "flagged" and "clean" never accumulates
        // toward the escape bound. Only a sustained elevation,
        // one that never lets a window read as naturally clean, can reach
        // it.
        let cap = 5;
        let mut counter = 0u64;
        for _ in 0..20 {
            let (c1, clean1) = apply_freeze_escape(false, counter, cap);
            assert!(!clean1, "a single flagged window must never itself escape the freeze");
            let (c2, clean2) = apply_freeze_escape(true, c1, cap);
            assert!(clean2);
            counter = c2;
        }
        assert_eq!(counter, 0);
    }

    #[test]
    fn the_gap_is_within_tolerance_when_the_fast_mean_sits_close_to_the_slow_mean() {
        assert!(fast_slow_gap_within_tolerance(105.0, 100.0, 0.15));
    }

    #[test]
    fn an_attack_shaped_spike_leaves_the_gap_outside_tolerance() {
        assert!(!fast_slow_gap_within_tolerance(5000.0, 100.0, 0.15));
    }

    #[test]
    fn a_zero_slow_mean_is_never_within_tolerance() {
        // Guards the division: a target with no slow reading yet (still in
        // warm-up, or at zero traffic) must not read as a drift
        // candidate just because 0/0 would otherwise look like agreement.
        assert!(!fast_slow_gap_within_tolerance(0.0, 0.0, 0.15));
    }

    #[test]
    fn a_naturally_clean_window_resets_the_drift_candidate_counter() {
        let (counter, confirmed) = apply_drift_confirmation(true, true, 42, 100);
        assert_eq!(counter, 0);
        assert!(!confirmed);
    }

    #[test]
    fn a_widening_gap_resets_the_drift_candidate_counter() {
        let (counter, confirmed) = apply_drift_confirmation(false, false, 42, 100);
        assert_eq!(counter, 0);
        assert!(!confirmed);
    }

    #[test]
    fn a_sustained_narrow_gap_confirms_drift_at_exactly_the_configured_bound() {
        let bound = 5;
        let mut counter = 0u64;
        let mut confirmed_at = None;
        for window in 1..=(bound + 2) {
            let (new_counter, confirmed) = apply_drift_confirmation(false, true, counter, bound);
            counter = new_counter;
            if confirmed {
                confirmed_at = Some(window);
                break;
            }
        }
        assert_eq!(confirmed_at, Some(bound));
    }

    #[test]
    fn a_cooldown_window_is_never_clean() {
        assert!(!window_is_clean(0, 3, 0.1, DEFAULT_DISTRIBUTED_DOMINANCE, 10.0, 100.0));
    }

    #[test]
    fn an_unflagged_window_is_clean() {
        assert!(window_is_clean(0, 0, 0.9, DEFAULT_DISTRIBUTED_DOMINANCE, 10.0, 100.0));
    }

    #[test]
    fn a_distributed_entropy_only_flag_still_updates_the_baseline() {
        // The false positive case. Without this the boundary freezes at its
        // warm-up value and the false positives sustain themselves.
        assert!(window_is_clean(FLAG_ENTROPY_ANOMALY, 0, 0.2, DEFAULT_DISTRIBUTED_DOMINANCE, 10.0, 100.0));
    }

    #[test]
    fn a_concentrated_entropy_flag_still_freezes_the_baseline() {
        // Concentration is what a real flood looks like, so this one has to
        // keep freezing.
        assert!(!window_is_clean(FLAG_ENTROPY_ANOMALY, 0, 0.85, DEFAULT_DISTRIBUTED_DOMINANCE, 10.0, 100.0));
    }

    #[test]
    fn an_entropy_flag_at_an_elevated_rate_freezes_the_baseline(){
        assert!(!window_is_clean(FLAG_ENTROPY_ANOMALY, 0, 0.2, DEFAULT_DISTRIBUTED_DOMINANCE, 500.0, 100.0));
    }

    #[test]
    fn the_entropy_sigma_floor_keeps_the_boundary_off_the_mean() {
        // A baseline built on uniform traffic produces a near zero standard
        // deviation, which would put the boundary on top of the mean and flag
        // about half of all ordinary windows.
        let raw_sigma_h = 0.0001_f64;
        let sigma_h = raw_sigma_h.clamp(DEFAULT_ENTROPY_SIGMA_FLOOR, DEFAULT_ENTROPY_SIGMA_CEILING);
        let mean_h = 0.98;
        let boundary = mean_h - 2.0 * sigma_h;
        // Compared against the floor itself rather than a literal, so this
        // keeps testing the intent if the floor is retuned.
        let gap = mean_h - boundary;
        assert!(
            gap >= 2.0 * DEFAULT_ENTROPY_SIGMA_FLOOR - f64::EPSILON,
            "boundary sat {gap:.4} below the mean, too close to be meaningful"
        );
    }

    #[test]
    fn the_entropy_sigma_ceiling_still_applies() {
        assert_eq!(0.9_f64.clamp(DEFAULT_ENTROPY_SIGMA_FLOOR, DEFAULT_ENTROPY_SIGMA_CEILING),
            DEFAULT_ENTROPY_SIGMA_CEILING);
    }

    #[test]
    fn a_busy_host_gets_a_higher_rate_sigma_floor_than_a_quiet_one() {
        let cfg = AnalysisConfig::default();
        let quiet = scaled_rate_floor(&cfg, 50.0);
        let busy = scaled_rate_floor(&cfg, 5000.0);
        assert!(busy > quiet, "busy floor {busy} was not above quiet floor {quiet}");
    }

    #[test]
    fn the_rate_sigma_floor_ratio_scales_with_the_targets_own_mean() {
        let cfg = AnalysisConfig::default();
        let mean_rate = 1000.0;
        assert_eq!(scaled_rate_floor(&cfg, mean_rate), cfg.rate_sigma_floor_ratio * mean_rate);
    }

    #[test]
    fn the_absolute_rate_sigma_floor_still_backstops_a_target_near_zero() {
        // A brand new target's mean is still climbing out of warm-up, so the
        // ratio alone would produce a floor near zero.
        let cfg = AnalysisConfig::default();
        assert_eq!(scaled_rate_floor(&cfg, 1.0), cfg.rate_sigma_floor);
    }

    /// A quiet window must not be read as an entropy anomaly.
    ///
    /// Entropy is 0.0 both for an empty window and for any window whose
    /// packets all came from one source, so a lull looks identical to a
    /// maximally concentrated flood. Once windows began closing on a
    /// timeout tick, that would flag every quiet second, mark the window
    /// dirty, and stop baseline persistence from saving.
    #[test]
    fn quiet_window_does_not_raise_an_entropy_anomaly() {
        // Derived the same way as production: mean minus k sigma over the
        // learned baseline, not a fixed threshold.
        let (mean_h, sigma_h, k) = (0.92_f64, 0.03_f64, 2.0_f64);
        let boundary = mean_h - k * sigma_h;

        let gate = DEFAULT_ENTROPY_MIN_PACKETS;

        // Empty window.
        assert!(!entropy_anomaly_fires(0.0, boundary, 0, gate));
        // A handful of packets from a single source also scores 0.0.
        assert!(!entropy_anomaly_fires(0.0, boundary, gate - 1, gate));

        // With a real sample behind it, concentration still fires.
        assert!(entropy_anomaly_fires(0.10, boundary, gate, gate));
        // And diverse traffic still does not.
        assert!(!entropy_anomaly_fires(0.95, boundary, gate, gate));
    }

    #[test]
    fn a_quiet_single_client_window_does_not_look_like_a_flood() {
        // The residual false positive the gate exists for. One client sending
        // a burst while the others are idle scores total concentration, which
        // is true and meaningless: there was only one participant.
        let boundary = 0.9417;
        let one_busy_client = 31; // packets, seen on the sensor VM

        assert!(!entropy_anomaly_fires(
            0.0,
            boundary,
            one_busy_client,
            DEFAULT_ENTROPY_MIN_PACKETS
        ));
        // The old gate of 20 let exactly this through.
        assert!(entropy_anomaly_fires(0.0, boundary, one_busy_client, MIN_PACKETS_TO_CLOSE));
    }

    #[test]
    fn a_real_flood_still_fires_through_the_gate() {
        // The flood seen on the VM: six figures of pps, so the packet count
        // clears any sane gate.
        assert!(entropy_anomaly_fires(0.0007, 0.9417, 50_000, DEFAULT_ENTROPY_MIN_PACKETS));
    }

    #[test]
    fn a_window_with_too_few_packets_does_not_teach_the_entropy_baseline() {
        let min = DEFAULT_ENTROPY_LEARN_MIN_PACKETS;
        assert!(!entropy_is_observed(0, min));
        assert!(!entropy_is_observed(min - 1, min));
        assert!(entropy_is_observed(min, min));
        assert!(entropy_is_observed(10_000, min));
    }

    #[test]
    fn warm_up_waits_for_entropy_samples_but_an_idle_target_still_leaves_it() {
        let warm = crate::welford::WARMUP_WINDOWS;
        let cap = DEFAULT_WARMUP_MAX_WINDOWS;
        assert!(warmup_in_progress(warm - 1, warm, cap));
        assert!(warmup_in_progress(warm, warm - 1, cap));
        assert!(warmup_in_progress(cap - 1, 0, cap));
        assert!(!warmup_in_progress(warm, warm, cap));
        assert!(!warmup_in_progress(cap, 0, cap));
    }

    #[test]
    fn an_empty_window_is_not_a_real_anomaly_for_the_cooldown() {
        let gate = DEFAULT_ENTROPY_MIN_PACKETS;
        assert!(!entropy_anomaly_fires(0.0, 0.9, 0, gate));
        assert!(entropy_anomaly_fires(0.0, 0.9, gate, gate));
    }

    #[test]
    fn a_victim_subnet_stops_creating_target_state_at_the_target_cap() {
        let mut cfg = AnalysisConfig::default();
        cfg.victim_targets = Some(crate::VictimTargets::Subnet {
            ip: "192.0.2.0".parse().unwrap(),
            prefix: 24,
        });
        cfg.max_targets = 3;
        let mut map = HashMap::new();
        for last in 1..=5u8 {
            let ip: IpAddr = format!("192.0.2.{last}").parse().unwrap();
            let made = ensure_target(&mut map, ip, &cfg, &None).is_some();
            assert_eq!(made, last <= 3, "host {last}");
        }
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn a_known_target_stays_tracked_after_the_cap_is_reached() {
        let mut cfg = AnalysisConfig::default();
        cfg.victim_targets = Some(crate::VictimTargets::Subnet {
            ip: "192.0.2.0".parse().unwrap(),
            prefix: 24,
        });
        cfg.max_targets = 1;
        let mut map = HashMap::new();
        let first: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(ensure_target(&mut map, first, &cfg, &None).is_some());
        assert!(ensure_target(&mut map, first, &cfg, &None).is_some());
    }

    #[test]
    fn the_flow_cap_is_configurable_rather_than_compiled_in() {
        let mut cfg = AnalysisConfig::default();
        assert_eq!(cfg.max_tracked_flows, crate::state::DEFAULT_MAX_TRACKED_FLOWS);
        cfg.max_tracked_flows = 1_048_576;
        assert_eq!(cfg.max_tracked_flows, 1_048_576);
    }

    #[test]
    fn the_kernel_map_sizes_default_to_the_compiled_object() {
        let sizes = crate::kernel::MapSizes::default();
        assert_eq!(sizes.sources, crate::kernel::DEFAULT_MAX_SOURCES);
        assert_eq!(sizes.flows, crate::kernel::DEFAULT_MAX_FLOWS);
        assert_eq!(sizes.protected_hosts, crate::kernel::DEFAULT_MAX_PROTECTED_HOSTS);
    }

    #[test]
    fn the_pcap_flow_cap_matches_the_kernel_flow_map_by_default() {
        // The two backends are only comparable if they bound the flow table
        // the same way. A change to one default must move the other.
        assert_eq!(
            crate::state::DEFAULT_MAX_TRACKED_FLOWS as u32,
            crate::kernel::DEFAULT_MAX_FLOWS,
            "the pcap and kernel flow caps have drifted apart"
        );
    }

    /// The flow map must stay bounded under a randomized-source flood, and
    /// flows already being tracked must keep counting once it is full.
    #[test]
    fn flow_map_is_bounded() {
        let mut flow_counts: HashMap<(IpAddr, IpAddr, u16, u8), u32> = HashMap::new();
        let dst = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100));
        let established = (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), dst, 80u16, 6u8);

        fn insert(map: &mut HashMap<(IpAddr, IpAddr, u16, u8), u32>, key: (IpAddr, IpAddr, u16, u8)) {
            let at_capacity = map.len() >= crate::state::DEFAULT_MAX_TRACKED_FLOWS;
            match map.get_mut(&key) {
                Some(c) => *c += 1,
                None if !at_capacity => {
                    map.insert(key, 1);
                }
                None => {}
            }
        }

        insert(&mut flow_counts, established);

        // Far more unique spoofed sources than the cap allows.
        for i in 0..(crate::state::DEFAULT_MAX_TRACKED_FLOWS as u32 + 5_000) {
            let src = IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i));
            insert(&mut flow_counts, (src, dst, (i % 65535) as u16, 6u8));
        }

        assert_eq!(
            flow_counts.len(),
            crate::state::DEFAULT_MAX_TRACKED_FLOWS,
            "flow map grew past its cap"
        );

        // The pre-existing flow must still be counting after the cap filled.
        let before = flow_counts[&established];
        insert(&mut flow_counts, established);
        assert_eq!(
            flow_counts[&established],
            before + 1,
            "an already-tracked flow stopped counting once the map filled"
        );
    }

    fn packet() -> PacketMeta {
        PacketMeta {
            direction: Direction::Ingress,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)),
            arrived_at: Instant::now(),
            protocol: Protocol::Tcp,
            dst_port: 80,
            source_port: 51234,
            ttl: 64,
            fingerprint_bucket: None,
            tcp_state: ddos_stage1_common::TCP_STATE_NONE,
        }
    }

    /// Windows must keep closing when no packets are arriving.
    ///
    /// Regression test. The loop used to be `for meta in rx`, so the
    /// window-close check only ran when a packet arrived and a lull meant no
    /// window ever closed. That bit hardest right after a successful block,
    /// when traffic to the victim drops to near zero by design: the EWMA
    /// stopped decaying, the cooldown counter stopped decrementing, and the
    /// V5 drop-rate metric went silent at exactly the moment it should have
    /// been reporting near-total mitigation.
    ///
    /// Counts feature vectors arriving over the real IPC socket rather than
    /// CSV rows, because warm-up windows send telemetry and then skip the
    /// CSV write.
    #[test]
    fn window_closes_during_a_traffic_lull() {
        let sock_path =
            std::env::temp_dir().join(format!("flod_tick_{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind test socket");

        let received = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&received);
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; FEATURE_VECTOR_BYTES];
                while stream.read_exact(&mut buf).is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        let cfg = AnalysisConfig {
            socket_path: sock_path.to_string_lossy().into_owned(),
            baseline_path: std::env::temp_dir()
                .join(format!("flod_tick_baseline_{}.json", std::process::id()))
                .to_string_lossy()
                .into_owned(),
            ..Default::default()
        };

        let (tx, rx) = bounded(1024);
        let handle = std::thread::spawn(move || run_analysis_thread(cfg, PacketSource::Channel(rx)));

        // Enough packets to satisfy MIN_PACKETS_TO_CLOSE, then stop sending.
        for _ in 0..25 {
            tx.send(packet()).expect("send");
        }
        std::thread::sleep(Duration::from_millis(900));
        let after_traffic = received.load(Ordering::SeqCst);

        // Go completely silent for well over the 1.0s hard cap. Any further
        // vectors can only have come from a timeout tick.
        std::thread::sleep(Duration::from_millis(1800));
        let after_silence = received.load(Ordering::SeqCst);

        drop(tx);
        let _ = handle.join();
        let _ = std::fs::remove_file(&sock_path);

        assert!(
            after_traffic > 0,
            "expected a window to close while packets were flowing, got none"
        );
        assert!(
            after_silence > after_traffic,
            "no window closed during the lull: {after_traffic} vectors before, \
             {after_silence} after 1.8s of silence. The analysis loop is only \
             advancing on packet arrival."
        );
    }
}
