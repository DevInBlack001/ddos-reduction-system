//! Analysis configuration and the per target running state.
//!
//! Separate from analysis.rs so the data lives apart from the pipeline that
//! operates on it. Fields are crate visible: this is internal wiring, not a
//! public API.

use crate::{
    entropy::EntropyAccumulator,
    ewma::EwmaState,
    persistence::{self, PersistedBaseline},
    welford::WelfordAccumulator,
};
use std::net::IpAddr;
use std::time::Instant;

// AnalysisConfig

/// Defaults for the tuning values on `AnalysisConfig`. Starting points, not
/// values proven optimal: the right floor depends on how much a given
/// network's traffic naturally varies.
pub const DEFAULT_ENTROPY_SIGMA_FLOOR: f64 = 0.05;
pub const DEFAULT_ENTROPY_SIGMA_CEILING: f64 = 0.15;
pub const DEFAULT_RATE_SIGMA_FLOOR: f64 = 50.0;
/// V9: rate sigma floor as a fraction of the target's own mean, measured
/// across three hosts to sit between 0.22 and 0.26 of each host's mean.
/// `DEFAULT_RATE_SIGMA_FLOOR` remains the absolute backstop for a target
/// still near zero during warm-up. See `docs/roadmap.md`.
pub const DEFAULT_RATE_SIGMA_FLOOR_RATIO: f64 = 0.24;
pub const DEFAULT_DISTRIBUTED_DOMINANCE: f64 = 0.40;
/// Five times the window close threshold. Sized so that "every packet came
/// from one source" is a statement about the traffic rather than about a
/// window that happened to be quiet. Not a measured value: raise it if quiet
/// single client windows are being flagged on your network.
pub const DEFAULT_ENTROPY_MIN_PACKETS: usize = 100;
/// Starting point, not a proven value: a window with fewer packets than this
/// has no meaningful entropy, so it does not teach the entropy baseline.
pub const DEFAULT_ENTROPY_LEARN_MIN_PACKETS: usize = 5;
/// Starting point, not a proven value: windows after which a target leaves
/// warm-up even if too few of them carried enough packets to teach entropy.
pub const DEFAULT_WARMUP_MAX_WINDOWS: u64 = 400;

/// Matches the kernel backend's FLOWS map, so both backends bound the flow
/// table the same way and stay comparable.
pub const DEFAULT_MAX_TRACKED_FLOWS: usize = 8192;

/// Targets tracked when a victim list or subnet is configured. A starting
/// point sized above a /24, not a measured optimum.
pub const DEFAULT_MAX_TARGETS: usize = 1024;

/// V16: flow slots per host. Starting points, not measured optima.
pub const DEFAULT_FLOW_SLOTS: u32 = 16_384;
pub const MIN_FLOW_SLOTS: u32 = 64;
pub const MAX_FLOW_SLOTS: u32 = 65_536;
/// Windows a flow may stay silent and keep its age.
pub const DEFAULT_FLOW_IDLE_WINDOWS: u32 = 20;
/// Age in windows at which a flow counts as long lived.
pub const DEFAULT_FLOW_LONG_AGE_WINDOWS: u32 = 30;
pub const DEFAULT_EMERGENCY_VOLUME_SIGMA: f64 = 10.0;
pub const DEFAULT_ENTROPY_K_FALLBACK: f64 = 0.8;
/// Was 0.2, below `DEFAULT_RATE_SIGMA_FLOOR_RATIO` (0.24), so
/// `raw.max(floor).min(ceiling)` always resolved to the ceiling and the rate
/// boundary could never adapt. 0.40 is an unmeasured starting point, not a
/// calibrated value: Stage B reruns `calibrate.py` against live traffic to
/// replace it. See `docs/roadmap.md`.
pub const DEFAULT_RATE_SIGMA_CEILING_RATIO: f64 = 0.40;
pub const DEFAULT_RATE_SIGMA_CEILING_FLOOR: f64 = 10000.0;
pub const DEFAULT_OUTLIER_SIGMA: f64 = 5.0;
/// Most the measured rate is scaled up for lost packets. A starting point,
/// not a measured optimum.
pub const DEFAULT_LOSS_MAX_CORRECTION: f64 = 4.0;
/// Loss share above which a window's entropy is not trusted and the window
/// does not update the baseline. A starting point, not a measured optimum.
pub const DEFAULT_LOSS_QUARANTINE_RATIO: f64 = 0.10;
/// Was a single flat ceiling (10000.0 pps) applied the same way to every
/// target regardless of its own traffic scale, so a quiet target's cap was
/// effectively meaningless while a busy target's own real growth
/// could be capped as if it were an attack. Scaled the same way
/// `rate_sigma_ceiling_ratio`/`floor` already scale the sigma ceiling:
/// a multiple of the target's own peacetime reference, with the old flat
/// value kept as the floor for a target that has none yet. 5.0 is an
/// unmeasured starting point, not a calibrated value. See `docs/roadmap.md`.
pub const DEFAULT_RATE_MEAN_CAP_RATIO: f64 = 5.0;
pub const DEFAULT_RATE_MEAN_CAP_FLOOR: f64 = 10000.0;
pub const DEFAULT_COOLDOWN_WINDOWS: u64 = 10;
pub const DEFAULT_COOLDOWN_K_FACTOR: f64 = 0.5;
pub const DEFAULT_PEACETIME_EWMA_WEIGHT: f64 = 0.001;
/// Roughly double `WARMUP_WINDOWS`: a target whose baseline has been
/// frozen this long has been elevated for longer than a brand new target's
/// own first look at its traffic would take to trust, so treating it as a
/// fresh baseline at that point costs nothing a fresh target's warm-up
/// does not already cost.
pub const DEFAULT_MAX_BASELINE_FREEZE_WINDOWS: u64 = 400;
/// V11: five times `welford::MAX_N`, so the slow accumulator keeps
/// responding to roughly five times as many windows as the fast one
/// before its own recency cap kicks in. Unmeasured starting point, not a
/// calibrated value. See `docs/roadmap.md`.
pub const DEFAULT_SLOW_WELFORD_MAX_N: u64 = 2500;
/// V11: how close the fast mean must sit to the slow accumulator's mean,
/// as a fraction of the slow mean, to count as a drift candidate this
/// window rather than an attack-shaped spike. Unmeasured starting point.
pub const DEFAULT_DRIFT_GAP_TOLERANCE: f64 = 0.15;
/// V11: consecutive drift-candidate windows needed before a frozen
/// baseline is accepted as drift. Roughly a quarter of
/// `DEFAULT_MAX_BASELINE_FREEZE_WINDOWS`: sustained agreement between two
/// independently-decaying accumulators is a stronger signal than either
/// accumulator alone, so this does not need to wait as long as the
/// freeze-escape cap does. Unmeasured starting point.
pub const DEFAULT_DRIFT_CONFIRM_WINDOWS: u64 = 100;

/// Runtime parameters for the analysis thread.
#[derive(Debug, Clone)]
pub struct AnalysisConfig {
    /// Anomaly detection multiplier (k in `μ ± k·σ`).
    /// Default: 2.0 (two standard deviations, as per the project specification).
    pub k: f64,
    /// EWMA smoothing factor α. Default: 0.125 (RFC 6298 TCP RTT constant).
    pub ewma_alpha: f64,
    /// Socket path for IPC to Stage 2. Default: `/run/ddos_stage1/stage1.sock`.
    pub socket_path: String,
    /// Monitored victim targets.
    pub victim_targets: Option<crate::VictimTargets>,
    /// Addresses carved out of victim_targets, most often the gateway's own
    /// address falling inside --victim-subnet. An address must match
    /// victim_targets and not appear here to be treated as protected.
    pub exclude_ips: Vec<IpAddr>,
    /// If Some, write every post-warmup feature vector to this CSV file.
    /// The file is created (or appended) at thread start.
    pub train_csv: Option<String>,
    /// Integer class label written into every CSV row.
    /// 0 = normal, 1 = flash_crowd, 2 = ddos
    pub train_label: u8,
    /// V4: where to persist/reload per-victim Welford/EWMA baselines across
    /// restarts. Default: `persistence::DEFAULT_BASELINE_PATH`
    /// (`/var/lib/ddos_stage1/baselines.json`, chosen to survive a reboot).
    pub baseline_path: String,
    /// V4: reject a persisted baseline older than this many seconds rather
    /// than trusting it. Default: `persistence::DEFAULT_TTL_SECS` (1 hour).
    pub baseline_ttl_secs: f64,
    /// V5: true when `--egress-interface` was supplied. Distinguishes "no
    /// egress sensor, drop rate unknown" from a measured 0% drop rate.
    pub egress_enabled: bool,
    /// Floor under the entropy standard deviation.
    ///
    /// The single most important tuning value after `k`. A baseline learned
    /// on uniform traffic produces a standard deviation near zero, which puts
    /// the boundary on top of the mean and flags roughly half of ordinary
    /// windows. Raise it when normal traffic varies more than the default
    /// assumes.
    pub entropy_sigma_floor: f64,
    /// Ceiling on the entropy standard deviation, so the boundary cannot
    /// drift so wide that nothing ever trips it.
    pub entropy_sigma_ceiling: f64,
    /// Floor under the rate standard deviation, for the same reason as the
    /// entropy floor. The absolute backstop; see `rate_sigma_floor_ratio`
    /// for the value actually applied once a target has a mean to scale
    /// against.
    pub rate_sigma_floor: f64,
    /// V9: rate sigma floor as a fraction of the target's own mean, mirroring
    /// what `rate_sigma_ceiling_ratio` already does one line below in the
    /// same expression. One global absolute floor cannot fit hosts spanning
    /// a wide range of mean rates: sized for the busiest host it leaves a
    /// quiet host needing several times its own normal volume before
    /// anything trips, and sized for the quietest it flags the busiest
    /// continuously, freezing that host's baseline and keeping its standard
    /// deviation from ever growing to reflect real variation. Scaling
    /// against the target's own mean gives each host its own floor,
    /// `rate_sigma_floor` remaining the absolute backstop for a target still
    /// near zero during warm-up.
    pub rate_sigma_floor_ratio: f64,
    /// Dominance below which traffic is too spread out to be a concentrated
    /// flood, whatever the entropy figure says.
    ///
    /// Stage 2 has its own copy of this idea in
    /// `dominant_ip_ratio_block_threshold`. They are separate processes and
    /// this one cannot read that file, so if you change one, change both.
    pub distributed_dominance: f64,
    /// Packets a window needs before its entropy is allowed to raise an
    /// anomaly.
    ///
    /// Concentration is only meaningful when there were enough packets for it
    /// to be surprising. A quiet window where one client happened to be the
    /// only one active reads as total concentration and is not an attack.
    /// Separate from the window close threshold on purpose: raising this must
    /// not change when windows close.
    pub entropy_min_packets: usize,
    /// Packets a window needs before its entropy updates the baseline or counts
    /// as a real anomaly for the cooldown. Applies after warm-up.
    pub entropy_learn_min_packets: usize,
    /// Bounds warm-up for an idle target. Warm-up normally ends once rate and
    /// entropy each have `WARMUP_WINDOWS` samples, and a window with too few
    /// packets adds no entropy sample.
    pub warmup_max_windows: u64,
    /// Cap on distinct flows tracked per window. The key is attacker
    /// controlled, so a randomized source flood would otherwise allocate an
    /// entry per packet. Raise it on a gateway that legitimately carries more
    /// concurrent flows than the default allows.
    pub max_tracked_flows: usize,
    /// Sources counted exactly per window. Past it, new sources go to a
    /// Count-Min Sketch. A starting point, not a proven optimum.
    pub max_exact_sources: usize,
    pub sketch_width: usize,
    pub sketch_promote_packets: u32,
    /// Targets with their own baseline when a victim list or subnet is set.
    /// Without one, tracking stops at 100. Default: 1024.
    pub max_targets: usize,
    /// Rate deviation, in standard deviations above the mean, past which
    /// entropy-based k scaling is bypassed and the plain multiplier applies.
    /// Stops a high-entropy botnet flood from raising its own threshold
    /// without bound.
    pub emergency_volume_sigma: f64,
    /// Divisor used for entropy-guided k scaling when the learned mean
    /// entropy is still 0.0, i.e. during warm-up.
    pub entropy_k_fallback: f64,
    /// The rate standard deviation's ceiling is this fraction of the mean,
    /// or `rate_sigma_ceiling_floor`, whichever is larger.
    pub rate_sigma_ceiling_ratio: f64,
    /// Floor under the rate sigma ceiling; see `rate_sigma_ceiling_ratio`.
    pub rate_sigma_ceiling_floor: f64,
    /// A sample this many standard deviations from the mean is rejected as
    /// an outlier rather than folded into the baseline.
    pub outlier_sigma: f64,
    /// Ceiling on the learned mean rate, as a multiple of the target's own
    /// peacetime reference, mirroring how `rate_sigma_ceiling_ratio` scales
    /// the sigma ceiling off the same target's mean.
    pub rate_mean_cap_ratio: f64,
    /// Floor under that ceiling, in packets per second, used before a
    /// target has a peacetime reference yet; see `rate_mean_cap_ratio`.
    pub rate_mean_cap_floor: f64,
    /// How many windows of heightened sensitivity follow a real anomaly.
    pub cooldown_windows: u64,
    /// How much a window inside the cooldown window reduces k, floored at
    /// 1.0 so it can never fall below one standard deviation.
    pub cooldown_k_factor: f64,
    /// EWMA weight used for the peacetime reference. Deliberately much
    /// smaller than `ewma_alpha`: the reference needs to move slower than
    /// the mean it guards, or it cannot tell drift from ordinary variation.
    pub peacetime_ewma_weight: f64,
    /// How many consecutive frozen windows a target's rate or entropy
    /// baseline may sit through before the current traffic is accepted as
    /// the new baseline regardless. Sustained legitimate growth otherwise
    /// freezes the baseline permanently: each window it stays above the
    /// stale boundary re-flags, which re-arms cooldown, which keeps the
    /// gate closed indefinitely, since nothing in that loop ever lets the
    /// boundary move to catch up. Bounded and configurable rather than
    /// indefinite: an attacker can force this open only by sustaining
    /// elevated traffic for at least this many windows, the same tradeoff
    /// a target's very first warm-up already makes for its initial
    /// baseline.
    pub max_baseline_freeze_windows: u64,
    /// V11: recency cap for each target's fast rate/entropy accumulator.
    /// Was `welford::MAX_N`, a compiled-in constant with no flag, until
    /// `slow_welford_max_n` below needed its own operator-facing cap:
    /// having one of the pair configurable and not the other would have
    /// been an odd asymmetry to ship. Default unchanged.
    pub welford_max_n: u64,
    /// V11: recency cap for each target's slow rate/entropy accumulator,
    /// which updates every window unconditionally, including while the
    /// fast accumulator above is frozen. A sustained gap between the two
    /// closing while the fast one stays frozen is a candidate for
    /// traffic drift rather than an attack-shaped spike: a spike moves the
    /// fast reading immediately but barely nudges a tracker with this many
    /// times the recency memory.
    pub slow_welford_max_n: u64,
    /// V11: how close the fast mean must sit to the slow mean, as a
    /// fraction of the slow mean, to count as a drift candidate this
    /// window.
    pub drift_gap_tolerance: f64,
    /// V11: consecutive drift-candidate windows needed before a frozen
    /// baseline is accepted as drift and allowed to update, same
    /// effect as reaching `max_baseline_freeze_windows` but on a
    /// independent, usually faster, path.
    pub drift_confirm_windows: u64,
    /// Largest factor the measured rate is scaled up by for lost packets.
    /// 1.0 turns the correction off.
    pub loss_max_correction: f64,
    /// A window losing more than this share of its packets skips the entropy
    /// check and the baseline update. 1.0 turns this off.
    pub loss_quarantine_ratio: f64,
    /// Receive loss reported by the capture threads.
    pub loss_monitor: std::sync::Arc<crate::loss::LossMonitor>,
    /// Per interface counters, reported to Stage 2 once a second next to the
    /// merged windows. Empty when nothing reads them.
    pub interface_stats: Vec<std::sync::Arc<crate::interface_readings::InterfaceStats>>,
    /// Each ingress interface's own rate baseline: boundary in standard
    /// deviations, and readings before it can flag. Starting points.
    pub interface_k: f64,
    pub interface_warmup: u32,
    /// V16: flow slots per host, the size of each host's flow state table.
    pub flow_slots: u32,
    /// V16: windows a flow may stay silent and keep its age.
    pub flow_idle_windows: u32,
    /// V16: age in windows at which a flow counts as long lived.
    pub flow_long_age_windows: u32,
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            k:           2.0,
            ewma_alpha:  crate::ewma::DEFAULT_ALPHA,
            socket_path: crate::ipc::SOCKET_PATH.to_string(),
            victim_targets: None,
            exclude_ips: Vec::new(),
            train_csv:   None,
            train_label: 0,
            baseline_path: persistence::DEFAULT_BASELINE_PATH.to_string(),
            baseline_ttl_secs: persistence::DEFAULT_TTL_SECS,
            egress_enabled: false,
            entropy_sigma_floor:   DEFAULT_ENTROPY_SIGMA_FLOOR,
            entropy_sigma_ceiling: DEFAULT_ENTROPY_SIGMA_CEILING,
            rate_sigma_floor:      DEFAULT_RATE_SIGMA_FLOOR,
            rate_sigma_floor_ratio: DEFAULT_RATE_SIGMA_FLOOR_RATIO,
            distributed_dominance: DEFAULT_DISTRIBUTED_DOMINANCE,
            entropy_min_packets:   DEFAULT_ENTROPY_MIN_PACKETS,
            entropy_learn_min_packets: DEFAULT_ENTROPY_LEARN_MIN_PACKETS,
            warmup_max_windows: DEFAULT_WARMUP_MAX_WINDOWS,
            max_tracked_flows:     DEFAULT_MAX_TRACKED_FLOWS,
            max_exact_sources:     crate::sketch::DEFAULT_MAX_EXACT,
            sketch_width:          crate::sketch::DEFAULT_SKETCH_WIDTH,
            sketch_promote_packets: crate::sketch::DEFAULT_PROMOTE_PACKETS,
            max_targets:           DEFAULT_MAX_TARGETS,
            emergency_volume_sigma: DEFAULT_EMERGENCY_VOLUME_SIGMA,
            entropy_k_fallback:     DEFAULT_ENTROPY_K_FALLBACK,
            rate_sigma_ceiling_ratio: DEFAULT_RATE_SIGMA_CEILING_RATIO,
            rate_sigma_ceiling_floor: DEFAULT_RATE_SIGMA_CEILING_FLOOR,
            outlier_sigma:          DEFAULT_OUTLIER_SIGMA,
            rate_mean_cap_ratio:    DEFAULT_RATE_MEAN_CAP_RATIO,
            rate_mean_cap_floor:    DEFAULT_RATE_MEAN_CAP_FLOOR,
            cooldown_windows:       DEFAULT_COOLDOWN_WINDOWS,
            cooldown_k_factor:      DEFAULT_COOLDOWN_K_FACTOR,
            peacetime_ewma_weight:  DEFAULT_PEACETIME_EWMA_WEIGHT,
            max_baseline_freeze_windows: DEFAULT_MAX_BASELINE_FREEZE_WINDOWS,
            welford_max_n:          crate::welford::MAX_N,
            slow_welford_max_n:     DEFAULT_SLOW_WELFORD_MAX_N,
            drift_gap_tolerance:    DEFAULT_DRIFT_GAP_TOLERANCE,
            drift_confirm_windows:  DEFAULT_DRIFT_CONFIRM_WINDOWS,
            loss_max_correction:    DEFAULT_LOSS_MAX_CORRECTION,
            loss_quarantine_ratio:  DEFAULT_LOSS_QUARANTINE_RATIO,
            loss_monitor:           std::sync::Arc::new(crate::loss::LossMonitor::new()),
            interface_stats:        Vec::new(),
            interface_k:            crate::interface_readings::WatchConfig::default().k,
            interface_warmup:       crate::interface_readings::WatchConfig::default().warmup_readings,
            flow_slots:             DEFAULT_FLOW_SLOTS,
            flow_idle_windows:      DEFAULT_FLOW_IDLE_WINDOWS,
            flow_long_age_windows:  DEFAULT_FLOW_LONG_AGE_WINDOWS,
        }
    }
}

impl AnalysisConfig {
    /// Whether `addr` should be tracked as a protected host: matching
    /// `victim_targets` (or nothing configured at all, meaning track
    /// everything, the dev/test mode without a BPF filter) and not carved
    /// back out via `exclude_ips`. The one place both backends decide this,
    /// so a kernel side trie and a pcap side check cannot drift apart.
    pub fn is_effectively_protected(&self, addr: &IpAddr) -> bool {
        let matches_targets = match &self.victim_targets {
            Some(targets) => targets.contains(addr),
            None => true,
        };
        matches_targets && !self.exclude_ips.contains(addr)
    }
}

#[cfg(test)]
mod exclude_ips_tests {
    use super::*;
    use crate::VictimTargets;

    fn subnet_cfg(exclude: Vec<IpAddr>) -> AnalysisConfig {
        AnalysisConfig {
            victim_targets: Some(VictimTargets::Subnet {
                ip: "192.0.2.0".parse().unwrap(),
                prefix: 24,
            }),
            exclude_ips: exclude,
            ..AnalysisConfig::default()
        }
    }

    #[test]
    fn a_host_inside_the_subnet_is_protected_when_nothing_is_excluded() {
        let cfg = subnet_cfg(vec![]);
        assert!(cfg.is_effectively_protected(&"192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn the_gateways_address_stops_being_protected_once_excluded() {
        let gateway: IpAddr = "192.0.2.1".parse().unwrap();
        let cfg = subnet_cfg(vec![gateway]);
        assert!(!cfg.is_effectively_protected(&gateway));
    }

    #[test]
    fn excluding_the_gateway_does_not_affect_other_hosts_in_the_subnet() {
        let gateway: IpAddr = "192.0.2.1".parse().unwrap();
        let cfg = subnet_cfg(vec![gateway]);
        assert!(cfg.is_effectively_protected(&"192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn a_host_outside_the_subnet_is_never_protected_exclusion_or_not() {
        let cfg = subnet_cfg(vec!["203.0.113.5".parse().unwrap()]);
        assert!(!cfg.is_effectively_protected(&"203.0.113.5".parse().unwrap()));
    }

    #[test]
    fn with_no_victim_targets_configured_everything_is_tracked_except_exclusions() {
        let excluded: IpAddr = "192.0.2.1".parse().unwrap();
        let cfg = AnalysisConfig {
            victim_targets: None,
            exclude_ips: vec![excluded],
            ..AnalysisConfig::default()
        };
        assert!(!cfg.is_effectively_protected(&excluded));
        assert!(cfg.is_effectively_protected(&"198.51.100.7".parse().unwrap()));
    }
}


/// Per-victim accumulated state: EWMA rate, entropy accumulator, protocol
/// counters, and the Welford baselines both metrics feed into.
#[derive(Debug)]
pub struct TargetState {
    pub(crate) ewma: EwmaState,
    pub(crate) entropy: EntropyAccumulator,
    pub(crate) tcp_count: u32,
    pub(crate) udp_count: u32,
    pub(crate) icmp_count: u32,
    pub(crate) sctp_count: u32,
    pub(crate) gre_count: u32,
    pub(crate) esp_count: u32,
    pub(crate) welford_rate: WelfordAccumulator,
    pub(crate) welford_entropy: WelfordAccumulator,
    pub(crate) peacetime_rate_ref: Option<f64>,
    pub(crate) peacetime_entropy_ref: Option<f64>,
    /// V11: second accumulator per metric, updated every window
    /// unconditionally (unlike `welford_rate`/`welford_entropy`, which
    /// freeze while a window is flagged), at a much longer recency cap.
    /// See `AnalysisConfig::slow_welford_max_n`.
    pub(crate) slow_welford_rate: WelfordAccumulator,
    pub(crate) slow_welford_entropy: WelfordAccumulator,
    pub(crate) window_id: u64,
    /// V7: source port entropy. Same lifecycle as `entropy` above, reset
    /// every window: it describes this window's port distribution, not a
    /// trend, so it is not persisted across restarts either.
    pub(crate) port_entropy: EntropyAccumulator<u16>,
    /// V7: TTL variance within the current window. A per-window shape
    /// descriptor, not a cross-window baseline, unlike `welford_rate` and
    /// `welford_entropy` below: there is no meaningful "baseline TTL
    /// variance" to carry across a restart, so this resets every window via
    /// `WelfordAccumulator::reset()` rather than persisting.
    pub(crate) welford_ttl: WelfordAccumulator,
    /// V7: TCP fingerprint bucket entropy for the current window. Same
    /// shape as `port_entropy` above: diversity across buckets, not a
    /// count, so it reuses the identical entropy math rather than a raw
    /// histogram this file would then have to reduce to entropy itself.
    pub(crate) fingerprint_entropy: EntropyAccumulator<u8>,
    /// V16: TCP connection attempts and teardowns in the current window.
    pub(crate) tcp_syn_count: u32,
    pub(crate) tcp_teardown_count: u32,
    /// V16: flow state table, created when the first flow is seen. Not
    /// persisted: it describes live connections, not a baseline.
    pub(crate) flow_table: Option<crate::flowstate::FlowTable>,
    pub(crate) window_packet_count: usize,
    /// V5: packets seen on the egress side for this victim in the current
    /// window, i.e. what survived filtering. Reset at every window close.
    /// Absent from `to_persisted()` because this is a measurement,
    /// not a statistical baseline, so it must not survive a restart.
    pub(crate) egress_packet_count: u64,
    pub(crate) last_window_close: Instant,
    pub(crate) cooldown_counter: usize,
    pub(crate) last_sent_time: f64,
    pub(crate) warmup_completed_logged: bool,
    /// How many consecutive windows this target's baseline has sat frozen.
    /// Not persisted: `to_persisted()` only snapshots from a clean window
    /// by construction, so a restored baseline was never mid-freeze, and a
    /// restart already gives warm-up its own fresh look regardless.
    pub(crate) consecutive_frozen_windows: u64,
    /// V11: same shape as `consecutive_frozen_windows` above, but counting
    /// consecutive windows where the fast and slow accumulators have
    /// agreed within `drift_gap_tolerance`. Not persisted, for the same
    /// reason: a restored baseline was never mid-confirmation either.
    pub(crate) consecutive_drift_candidate_windows: u64,
    /// Loss monitor totals at this target's previous window close.
    pub(crate) loss_snapshot: (u64, u64),
    /// Packets the kernel backend counted this window.
    pub(crate) kernel_counted: u64,
    /// Packets whose source reached the kernel backend's histogram.
    pub(crate) kernel_seen: u64,
}

impl TargetState {
    pub fn set_source_limits(&mut self, max_exact: usize, width: usize, promote_at: u32) {
        self.entropy = EntropyAccumulator::with_limits(
            max_exact,
            width,
            crate::sketch::DEFAULT_MAX_HEAVY,
            promote_at,
        );
    }

    /// Create a fresh target state, or restore the accumulators, rate,
    /// cooldown, and peacetime references from `persisted` when a baseline
    /// for this address was loaded and is still within its TTL.
    ///
    /// Everything NOT restored here (window_id, timing fields)
    /// is intentionally transient and correctly starts fresh regardless;
    /// see persistence.rs's module docs for why only the statistical
    /// baseline itself is worth carrying across a restart.
    pub fn new(
        ewma_alpha: f64,
        welford_max_n: u64,
        slow_welford_max_n: u64,
        persisted: Option<&PersistedBaseline>,
    ) -> Self {
        let mut welford_rate = WelfordAccumulator::new(welford_max_n);
        let mut welford_entropy = WelfordAccumulator::new(welford_max_n);
        let mut slow_welford_rate = WelfordAccumulator::new(slow_welford_max_n);
        let mut slow_welford_entropy = WelfordAccumulator::new(slow_welford_max_n);
        let mut ewma = EwmaState::with_alpha(ewma_alpha);
        let mut cooldown_counter = 0;
        let mut peacetime_rate_ref = None;
        let mut peacetime_entropy_ref = None;

        if let Some(p) = persisted {
            welford_rate.n = p.rate_n;
            welford_rate.mean = p.rate_mean;
            welford_rate.m2 = p.rate_m2;
            welford_entropy.n = p.entropy_n;
            welford_entropy.mean = p.entropy_mean;
            welford_entropy.m2 = p.entropy_m2;
            slow_welford_rate.n = p.slow_rate_n;
            slow_welford_rate.mean = p.slow_rate_mean;
            slow_welford_rate.m2 = p.slow_rate_m2;
            slow_welford_entropy.n = p.slow_entropy_n;
            slow_welford_entropy.mean = p.slow_entropy_mean;
            slow_welford_entropy.m2 = p.slow_entropy_m2;
            ewma.set_value(p.ewma_rate);
            cooldown_counter = p.cooldown_counter;
            peacetime_rate_ref = p.peacetime_rate_ref;
            peacetime_entropy_ref = p.peacetime_entropy_ref;
        }

        Self {
            ewma,
            entropy: EntropyAccumulator::new(),
            tcp_count: 0,
            udp_count: 0,
            icmp_count: 0,
            sctp_count: 0,
            gre_count: 0,
            esp_count: 0,
            welford_rate,
            welford_entropy,
            peacetime_rate_ref,
            peacetime_entropy_ref,
            slow_welford_rate,
            slow_welford_entropy,
            window_id: 0,
            port_entropy: EntropyAccumulator::new(),
            welford_ttl: WelfordAccumulator::default(),
            fingerprint_entropy: EntropyAccumulator::new(),
            tcp_syn_count: 0,
            tcp_teardown_count: 0,
            flow_table: None,
            window_packet_count: 0,
            egress_packet_count: 0,
            last_window_close: Instant::now(),
            cooldown_counter,
            last_sent_time: 0.0,
            warmup_completed_logged: false,
            consecutive_frozen_windows: 0,
            consecutive_drift_candidate_windows: 0,
            loss_snapshot: (0, 0),
            kernel_counted: 0,
            kernel_seen: 0,
        }
    }

    /// Snapshot this target's current baseline for persistence (V4). Called
    /// only from a clean window (see the save-trigger site in
    /// `run_analysis_thread`) so a snapshot can never capture mid-attack
    /// state.
    pub fn to_persisted(&self) -> PersistedBaseline {
        PersistedBaseline {
            rate_n: self.welford_rate.n,
            rate_mean: self.welford_rate.mean,
            rate_m2: self.welford_rate.m2,
            entropy_n: self.welford_entropy.n,
            entropy_mean: self.welford_entropy.mean,
            entropy_m2: self.welford_entropy.m2,
            ewma_rate: self.ewma.snapshot(),
            cooldown_counter: self.cooldown_counter,
            peacetime_rate_ref: self.peacetime_rate_ref,
            peacetime_entropy_ref: self.peacetime_entropy_ref,
            slow_rate_n: self.slow_welford_rate.n,
            slow_rate_mean: self.slow_welford_rate.mean,
            slow_rate_m2: self.slow_welford_rate.m2,
            slow_entropy_n: self.slow_welford_entropy.n,
            slow_entropy_mean: self.slow_welford_entropy.mean,
            slow_entropy_m2: self.slow_welford_entropy.m2,
        }
    }
}
