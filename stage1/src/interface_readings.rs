//! Per interface readings for the gateway's capture interfaces.
//!
//! Detection works on the merged traffic of every interface. These counters
//! keep each interface's own figures so the dashboard can show where traffic
//! arrived and left, next to the merged reading.
//!
//! Every interface gets one `InterfaceStats`. The capture threads (pcap) or the
//! kernel drain update it, and the analysis loop turns the totals into a
//! report about once a second.

use crate::{capture::Direction, loss::LossMonitor};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

/// Magic of an interface report frame. A report shares the socket with the
/// feature vector frames and is told apart by this marker.
pub const REPORT_MAGIC: [u8; 4] = *b"FLOU";

/// Version of the report layout. Raise it with any change to the record.
pub const REPORT_VERSION: u16 = 2;

/// Bytes in one interface record: name, direction, flags, packets, rate, loss,
/// baseline mean and baseline boundary. Python format: `<16sBB6xQdddd`.
pub const RECORD_BYTES: usize = 64;

/// Flag bits of a record. Set when the interface's rate is above its own
/// boundary, and when its baseline has finished learning.
pub const FLAG_UNUSUAL: u8 = 0b01;
pub const FLAG_BASELINE_READY: u8 = 0b10;

/// Settings for the per interface baseline. Starting points, not proven values.
#[derive(Debug, Clone, Copy)]
pub struct WatchConfig {
    /// Boundary is the mean plus this many standard deviations.
    pub k: f64,
    /// Readings (about one a second) before an interface can be called unusual.
    pub warmup_readings: u32,
    /// Floors for the standard deviation, as in the merged rate: pps and share of the mean.
    pub sigma_floor: f64,
    pub sigma_floor_ratio: f64,
    /// Consecutive unusual readings after which the traffic is accepted as the new normal.
    pub freeze_escape: u32,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self { k: 4.0, warmup_readings: 120, sigma_floor: 50.0, sigma_floor_ratio: 0.24, freeze_escape: 400 }
    }
}

/// One ingress interface's own rate baseline.
struct Watch {
    rate: crate::welford::WelfordAccumulator,
    readings: u32,
    unusual_run: u32,
}

impl Watch {
    fn new() -> Self {
        Self { rate: crate::welford::WelfordAccumulator::default(), readings: 0, unusual_run: 0 }
    }

    fn export(&self) -> crate::persistence::PersistedInterface {
        crate::persistence::PersistedInterface {
            n: self.rate.n,
            mean: self.rate.mean,
            m2: self.rate.m2,
            readings: self.readings,
        }
    }

    fn restore(&mut self, saved: &crate::persistence::PersistedInterface) {
        if saved.mean.is_finite() && saved.m2.is_finite() && saved.mean >= 0.0 && saved.m2 >= 0.0 {
            self.rate.n = saved.n;
            self.rate.mean = saved.mean;
            self.rate.m2 = saved.m2;
            self.readings = saved.readings;
        }
    }

    /// Judge one reading against the baseline, then learn from it unless it was unusual.
    /// Returns (flags, mean, boundary).
    fn judge(&mut self, rate: f64, cfg: &WatchConfig) -> (u8, f64, f64) {
        let sigma = self
            .rate
            .std_dev()
            .max(cfg.sigma_floor_ratio * self.rate.mean)
            .max(cfg.sigma_floor);
        let mean = self.rate.mean;
        let boundary = mean + cfg.k * sigma;
        let ready = self.readings >= cfg.warmup_readings;
        let unusual = ready && rate > boundary;
        if !unusual || self.unusual_run >= cfg.freeze_escape {
            self.rate.update(rate);
            self.unusual_run = 0;
        } else {
            self.unusual_run += 1;
        }
        self.readings = self.readings.saturating_add(1);
        let mut flags = 0;
        if unusual {
            flags |= FLAG_UNUSUAL;
        }
        if ready {
            flags |= FLAG_BASELINE_READY;
        }
        (flags, mean, boundary)
    }
}

/// Longest interface name sent. Linux names are at most 15 characters.
pub const NAME_BYTES: usize = 16;

/// Loss figure sent when an interface has no loss measurement (the kernel
/// backend does not count drops per interface).
pub const LOSS_UNKNOWN: f64 = -1.0;

/// How often a report is built.
pub const REPORT_INTERVAL: Duration = Duration::from_secs(1);

/// Cumulative counters for one interface.
#[derive(Debug)]
pub struct InterfaceStats {
    pub name: String,
    pub direction: Direction,
    packets: AtomicU64,
    /// Whether `loss` is filled in by the backend.
    pub measures_loss: bool,
    pub loss: LossMonitor,
}

impl InterfaceStats {
    pub fn new(name: &str, direction: Direction, measures_loss: bool) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            direction,
            packets: AtomicU64::new(0),
            measures_loss,
            loss: LossMonitor::new(),
        })
    }

    /// Count packets seen on this interface (pcap backend).
    pub fn add_packets(&self, n: u64) {
        self.packets.fetch_add(n, Ordering::Relaxed);
    }

    /// Replace the total with a cumulative figure read from the kernel maps.
    pub fn set_packets(&self, total: u64) {
        self.packets.store(total, Ordering::Relaxed);
    }

    pub fn packets(&self) -> u64 {
        self.packets.load(Ordering::Relaxed)
    }
}

/// One interface's reading for the last report interval.
#[derive(Debug, Clone, PartialEq)]
pub struct InterfaceReading {
    pub name: String,
    pub direction: Direction,
    pub packets: u64,
    pub rate: f64,
    pub loss: f64,
    /// FLAG_UNUSUAL and FLAG_BASELINE_READY bits. Egress interfaces carry none.
    pub flags: u8,
    /// The interface's own mean rate, and the rate above which it is unusual.
    pub baseline_mean: f64,
    pub baseline_boundary: f64,
}

/// The NIC's own counters for an interface, as (packets, dropped): transmit
/// counters for an egress interface and receive counters for an ingress one.
/// None when the name is not a plain interface name or a counter is unreadable.
pub fn read_nic(name: &str, direction: Direction) -> Option<(u64, u64)> {
    if name.is_empty() || name.contains('/') || name.contains("..") {
        return None;
    }
    let read = |file: &str| -> Option<u64> {
        std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{file}"))
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    let (packets, errors, dropped) = match direction {
        Direction::Egress => ("tx_packets", "tx_errors", "tx_dropped"),
        Direction::Ingress => ("rx_packets", "rx_errors", "rx_dropped"),
    };
    Some((read(packets)?, read(errors)? + read(dropped)?))
}

/// Fewest packets an interval must have attempted before its drop share means
/// anything. One dropped packet out of two is not 50% loss. A starting point,
/// not a proven value.
pub const MIN_NIC_PACKETS: u64 = 100;

/// Packets the XDP program dropped on purpose (blocked sources), cumulative.
/// The NIC counts these in its own drop counter, so they are taken out of the
/// ingress loss figure. Filled by the kernel backend.
static XDP_DROPS: AtomicU64 = AtomicU64::new(0);

pub fn set_xdp_drops(total: u64) {
    XDP_DROPS.store(total, Ordering::Relaxed);
}

fn xdp_drops() -> u64 {
    XDP_DROPS.load(Ordering::Relaxed)
}

/// Share of the NIC drops that are real loss once the program's own drops are
/// taken out, between 0 and 1. `dropped` is the NIC drop count over the
/// interval across the ingress interfaces and `deliberate` the program's.
pub fn real_drop_share(dropped: u64, deliberate: u64) -> f64 {
    if dropped == 0 {
        return 0.0;
    }
    dropped.saturating_sub(deliberate) as f64 / dropped as f64
}

/// Share of packets the NIC failed to move between two readings of
/// (packets, dropped): dropped / (packets + dropped), 0 when too few packets
/// moved for the ratio to mean anything.
pub fn nic_loss(previous: (u64, u64), now: (u64, u64)) -> f64 {
    scaled_nic_loss(previous, now, 1.0)
}

/// Like `nic_loss`, with only the fraction `keep` of the drops counted.
pub fn scaled_nic_loss(previous: (u64, u64), now: (u64, u64), keep: f64) -> f64 {
    let sent = now.0.saturating_sub(previous.0);
    let dropped = now.1.saturating_sub(previous.1);
    let total = sent + dropped;
    if total < MIN_NIC_PACKETS {
        0.0
    } else {
        dropped as f64 * keep.clamp(0.0, 1.0) / total as f64
    }
}

/// Turns the cumulative counters into per interval readings.
pub struct InterfaceTracker {
    stats: Vec<Arc<InterfaceStats>>,
    previous: Vec<(u64, (u64, u64))>,
    /// Previous NIC transmit counters for egress interfaces whose backend
    /// does not measure loss itself (the kernel backend).
    previous_nic: Vec<Option<(u64, u64)>>,
    previous_xdp_drops: u64,
    last: Instant,
    watch_cfg: WatchConfig,
    /// One baseline per ingress interface, None for an egress interface.
    watches: Vec<Option<Watch>>,
}

impl InterfaceTracker {
    #[cfg(test)]
    pub fn new(stats: Vec<Arc<InterfaceStats>>) -> Self {
        Self::with_watch(stats, WatchConfig::default())
    }

    pub fn with_watch(stats: Vec<Arc<InterfaceStats>>, watch_cfg: WatchConfig) -> Self {
        let previous = stats.iter().map(|s| (s.packets(), s.loss.snapshot())).collect();
        let previous_nic = stats.iter().map(|s| Self::nic_source(s).then(|| read_nic(&s.name, s.direction)).flatten()).collect();
        let watches = stats.iter().map(|s| (s.direction == Direction::Ingress).then(Watch::new)).collect();
        Self { stats, previous, previous_nic, previous_xdp_drops: xdp_drops(), last: Instant::now(), watch_cfg, watches }
    }

    /// Whether this interface's loss comes from the NIC's own counters, which
    /// is the case when the backend does not measure loss itself (kernel).
    fn nic_source(s: &InterfaceStats) -> bool {
        !s.measures_loss
    }

    pub fn is_empty(&self) -> bool {
        self.stats.is_empty()
    }

    /// The ingress interfaces' baselines, keyed by name, for saving.
    pub fn export_watches(&self) -> std::collections::HashMap<String, crate::persistence::PersistedInterface> {
        self.stats
            .iter()
            .zip(self.watches.iter())
            .filter_map(|(s, w)| Some((s.name.clone(), w.as_ref()?.export())))
            .collect()
    }

    /// Start from saved baselines for the interfaces that have one.
    pub fn restore_watches(&mut self, saved: &std::collections::HashMap<String, crate::persistence::PersistedInterface>) {
        for (s, w) in self.stats.iter().zip(self.watches.iter_mut()) {
            if let (Some(watch), Some(p)) = (w.as_mut(), saved.get(&s.name)) {
                watch.restore(p);
            }
        }
    }

    pub fn due(&self) -> bool {
        self.last.elapsed() >= REPORT_INTERVAL
    }

    /// Readings since the previous call.
    pub fn read(&mut self) -> Vec<InterfaceReading> {
        let elapsed = self.last.elapsed().as_secs_f64();
        self.last = Instant::now();
        let nic_now: Vec<Option<(u64, u64)>> = self
            .stats
            .iter()
            .map(|s| Self::nic_source(s).then(|| read_nic(&s.name, s.direction)).flatten())
            .collect();
        let xdp_now = xdp_drops();
        let deliberate = xdp_now.saturating_sub(self.previous_xdp_drops);
        self.previous_xdp_drops = xdp_now;
        let ingress_dropped: u64 = self
            .stats
            .iter()
            .enumerate()
            .filter(|(_, s)| s.direction == Direction::Ingress)
            .filter_map(|(i, _)| Some(nic_now[i]?.1.saturating_sub(self.previous_nic[i]?.1)))
            .sum();
        let ingress_keep = real_drop_share(ingress_dropped, deliberate);
        let mut out = Vec::with_capacity(self.stats.len());
        for (i, s) in self.stats.iter().enumerate() {
            let packets = s.packets();
            let loss_now = s.loss.snapshot();
            let (prev_packets, prev_loss) = self.previous[i];
            let rate = if elapsed > 0.0 {
                packets.saturating_sub(prev_packets) as f64 / elapsed
            } else {
                0.0
            };
            let loss = if s.measures_loss {
                crate::loss::loss_ratio(prev_loss, loss_now)
            } else if Self::nic_source(s) {
                let now = nic_now[i];
                let keep = if s.direction == Direction::Ingress { ingress_keep } else { 1.0 };
                let loss = match (self.previous_nic[i], now) {
                    (Some(before), Some(after)) => scaled_nic_loss(before, after, keep),
                    _ => LOSS_UNKNOWN,
                };
                self.previous_nic[i] = now;
                loss
            } else {
                LOSS_UNKNOWN
            };
            self.previous[i] = (packets, loss_now);
            let (flags, baseline_mean, baseline_boundary) = match self.watches[i].as_mut() {
                Some(watch) => watch.judge(rate, &self.watch_cfg),
                None => (0, 0.0, 0.0),
            };
            out.push(InterfaceReading {
                name: s.name.clone(),
                direction: s.direction,
                packets,
                rate,
                loss,
                flags,
                baseline_mean,
                baseline_boundary,
            });
        }
        out
    }
}

/// Serialise readings as one report frame: the 8 byte header (magic, version,
/// payload length) then one 64 byte record per interface, little endian.
pub fn encode_report(readings: &[InterfaceReading]) -> Vec<u8> {
    let payload = readings.len() * RECORD_BYTES;
    let mut frame = Vec::with_capacity(8 + payload);
    frame.extend_from_slice(&REPORT_MAGIC);
    frame.extend_from_slice(&REPORT_VERSION.to_le_bytes());
    frame.extend_from_slice(&(payload as u16).to_le_bytes());
    for r in readings {
        let mut name = [0u8; NAME_BYTES];
        let bytes = r.name.as_bytes();
        let n = bytes.len().min(NAME_BYTES);
        name[..n].copy_from_slice(&bytes[..n]);
        frame.extend_from_slice(&name);
        frame.push(match r.direction {
            Direction::Ingress => 0,
            Direction::Egress => 1,
        });
        frame.push(r.flags);
        frame.extend_from_slice(&[0u8; 6]);
        frame.extend_from_slice(&r.packets.to_le_bytes());
        frame.extend_from_slice(&r.rate.to_le_bytes());
        frame.extend_from_slice(&r.loss.to_le_bytes());
        frame.extend_from_slice(&r.baseline_mean.to_le_bytes());
        frame.extend_from_slice(&r.baseline_boundary.to_le_bytes());
    }
    frame
}

/// The interface index of `name`, read from sysfs.
pub fn ifindex(name: &str) -> Option<u32> {
    if name.is_empty() || name.contains('/') {
        return None;
    }
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_frame_starts_with_the_report_magic_and_the_payload_length() {
        let frame = encode_report(&[InterfaceReading {
            name: "eth0".into(),
            direction: Direction::Ingress,
            packets: 10,
            rate: 5.0,
            loss: 0.0,
            flags: 0,
            baseline_mean: 0.0,
            baseline_boundary: 0.0,
        }]);
        assert_eq!(&frame[..4], b"FLOU");
        assert_eq!(u16::from_le_bytes([frame[4], frame[5]]), REPORT_VERSION);
        assert_eq!(u16::from_le_bytes([frame[6], frame[7]]) as usize, RECORD_BYTES);
        assert_eq!(frame.len(), 8 + RECORD_BYTES);
    }

    #[test]
    fn a_record_carries_name_direction_packets_rate_and_loss_in_order() {
        let frame = encode_report(&[InterfaceReading {
            name: "enp8s0".into(),
            direction: Direction::Egress,
            packets: 123_456,
            rate: 2500.5,
            loss: 0.25,
            flags: FLAG_UNUSUAL | FLAG_BASELINE_READY,
            baseline_mean: 100.5,
            baseline_boundary: 900.25,
        }]);
        let rec = &frame[8..];
        assert_eq!(&rec[..6], b"enp8s0");
        assert!(rec[6..16].iter().all(|b| *b == 0));
        assert_eq!(rec[16], 1);
        assert_eq!(rec[17], 0b11);
        assert_eq!(u64::from_le_bytes(rec[24..32].try_into().unwrap()), 123_456);
        assert_eq!(f64::from_le_bytes(rec[32..40].try_into().unwrap()), 2500.5);
        assert_eq!(f64::from_le_bytes(rec[40..48].try_into().unwrap()), 0.25);
        assert_eq!(f64::from_le_bytes(rec[48..56].try_into().unwrap()), 100.5);
        assert_eq!(f64::from_le_bytes(rec[56..64].try_into().unwrap()), 900.25);
    }

    fn quick_watch() -> WatchConfig {
        WatchConfig { k: 4.0, warmup_readings: 20, sigma_floor: 5.0, sigma_floor_ratio: 0.1, freeze_escape: 30 }
    }

    #[test]
    fn an_interface_is_not_called_unusual_before_its_baseline_is_ready() {
        let mut w = Watch::new();
        let cfg = quick_watch();
        for _ in 0..cfg.warmup_readings {
            let (flags, _, _) = w.judge(1000.0, &cfg);
            assert_eq!(flags, 0);
        }
        let (flags, _, _) = w.judge(1000.0, &cfg);
        assert_eq!(flags, FLAG_BASELINE_READY);
    }

    #[test]
    fn a_rate_far_above_the_interfaces_own_baseline_is_flagged() {
        let mut w = Watch::new();
        let cfg = quick_watch();
        for i in 0..40 {
            w.judge(100.0 + (i % 3) as f64, &cfg);
        }
        let (flags, mean, boundary) = w.judge(5000.0, &cfg);
        assert_eq!(flags, FLAG_UNUSUAL | FLAG_BASELINE_READY);
        assert!(mean > 90.0 && mean < 120.0);
        assert!(boundary < 5000.0);
    }

    #[test]
    fn an_unusual_reading_does_not_move_the_baseline() {
        let mut w = Watch::new();
        let cfg = quick_watch();
        for _ in 0..40 {
            w.judge(100.0, &cfg);
        }
        let before = w.rate.mean;
        w.judge(5000.0, &cfg);
        assert_eq!(w.rate.mean, before);
    }

    #[test]
    fn a_lasting_change_is_accepted_as_the_new_normal_after_the_freeze_escape() {
        let mut w = Watch::new();
        let cfg = quick_watch();
        for _ in 0..40 {
            w.judge(100.0, &cfg);
        }
        let mut last = 0;
        for _ in 0..300 {
            last = w.judge(5000.0, &cfg).0;
        }
        assert_eq!(last & FLAG_UNUSUAL, 0);
    }

    #[test]
    fn a_quiet_interface_does_not_hide_a_busy_one() {
        let busy = InterfaceStats::new("eth0", Direction::Ingress, true);
        let quiet = InterfaceStats::new("eth1", Direction::Ingress, true);
        let cfg = quick_watch();
        let mut tracker = InterfaceTracker::with_watch(vec![busy.clone(), quiet.clone()], cfg);
        for _ in 0..40 {
            busy.add_packets(1000);
            quiet.add_packets(20);
            std::thread::sleep(Duration::from_millis(2));
            tracker.read();
        }
        quiet.add_packets(500_000);
        std::thread::sleep(Duration::from_millis(5));
        let r = tracker.read();
        assert_eq!(r[0].flags & FLAG_UNUSUAL, 0);
        assert_eq!(r[1].flags & FLAG_UNUSUAL, FLAG_UNUSUAL);
    }

    #[test]
    fn a_restored_baseline_flags_a_surge_straight_after_a_restart() {
        let busy = InterfaceStats::new("eth0", Direction::Ingress, true);
        let cfg = quick_watch();
        let mut first = InterfaceTracker::with_watch(vec![busy.clone()], cfg);
        for _ in 0..40 {
            busy.add_packets(100);
            std::thread::sleep(Duration::from_millis(2));
            first.read();
        }
        let saved = first.export_watches();
        assert!(saved.contains_key("eth0"));

        let after = InterfaceStats::new("eth0", Direction::Ingress, true);
        let mut second = InterfaceTracker::with_watch(vec![after.clone()], cfg);
        second.restore_watches(&saved);
        after.add_packets(5_000_000);
        std::thread::sleep(Duration::from_millis(5));
        let r = second.read();
        assert_eq!(r[0].flags & FLAG_BASELINE_READY, FLAG_BASELINE_READY);
        assert_eq!(r[0].flags & FLAG_UNUSUAL, FLAG_UNUSUAL);
    }

    #[test]
    fn a_saved_baseline_with_a_bad_number_is_ignored() {
        let mut w = Watch::new();
        w.restore(&crate::persistence::PersistedInterface { n: 5, mean: f64::NAN, m2: 1.0, readings: 500 });
        assert_eq!(w.readings, 0);
    }

    #[test]
    fn an_egress_interface_has_no_baseline_flags() {
        let out = InterfaceStats::new("eth9", Direction::Egress, true);
        let mut tracker = InterfaceTracker::with_watch(vec![out.clone()], quick_watch());
        out.add_packets(1_000_000);
        let r = tracker.read();
        assert_eq!(r[0].flags, 0);
    }

    #[test]
    fn nic_loss_is_the_dropped_share_of_what_was_attempted() {
        assert_eq!(nic_loss((1000, 5), (1900, 105)), 0.1);
        assert_eq!(nic_loss((1000, 5), (1000, 5)), 0.0);
        assert_eq!(nic_loss((1000, 5), (900, 4)), 0.0);
    }

    #[test]
    fn drops_the_program_made_on_purpose_are_not_counted_as_loss() {
        assert_eq!(real_drop_share(1000, 1000), 0.0);
        assert_eq!(real_drop_share(1000, 900), 0.1);
        assert_eq!(real_drop_share(1000, 0), 1.0);
        assert_eq!(real_drop_share(0, 50), 0.0);
        assert_eq!(real_drop_share(100, 500), 0.0);
    }

    #[test]
    fn a_scaled_nic_loss_counts_only_the_kept_share_of_the_drops() {
        assert_eq!(scaled_nic_loss((0, 0), (900, 100), 1.0), 0.1);
        assert_eq!(scaled_nic_loss((0, 0), (900, 100), 0.5), 0.05);
        assert_eq!(scaled_nic_loss((0, 0), (900, 100), 0.0), 0.0);
        assert_eq!(scaled_nic_loss((0, 0), (900, 100), 3.0), 0.1);
    }

    #[test]
    fn a_handful_of_packets_does_not_read_as_loss() {
        assert_eq!(nic_loss((1000, 5), (1001, 6)), 0.0);
        assert_eq!(nic_loss((0, 0), (MIN_NIC_PACKETS - 1, 0)), 0.0);
        assert!(nic_loss((0, 0), (MIN_NIC_PACKETS - 10, 10)) > 0.0);
    }

    #[test]
    fn a_name_that_could_leave_the_interface_directory_is_not_read() {
        assert_eq!(read_nic("../lo", Direction::Egress), None);
        assert_eq!(read_nic("a/b", Direction::Ingress), None);
        assert_eq!(read_nic("", Direction::Ingress), None);
    }

    #[test]
    fn a_real_interface_has_counters_in_both_directions_and_a_missing_one_does_not() {
        assert!(read_nic("lo", Direction::Egress).is_some());
        assert!(read_nic("lo", Direction::Ingress).is_some());
        assert_eq!(read_nic("no_such_if0", Direction::Egress), None);
    }

    #[test]
    fn a_kernel_mode_interface_reports_loss_from_the_nic_on_both_sides() {
        let egress = InterfaceStats::new("lo", Direction::Egress, false);
        let ingress = InterfaceStats::new("lo", Direction::Ingress, false);
        let mut tracker = InterfaceTracker::new(vec![egress, ingress]);
        let readings = tracker.read();
        for r in &readings {
            assert!(r.loss >= 0.0 && r.loss <= 1.0);
        }
    }

    #[test]
    fn an_interface_the_nic_cannot_be_read_for_stays_unknown() {
        let missing = InterfaceStats::new("no_such_if0", Direction::Ingress, false);
        let mut tracker = InterfaceTracker::new(vec![missing]);
        assert_eq!(tracker.read()[0].loss, LOSS_UNKNOWN);
    }

    #[test]
    fn a_long_interface_name_is_cut_to_sixteen_bytes() {
        let frame = encode_report(&[InterfaceReading {
            name: "a_name_much_longer_than_sixteen".into(),
            direction: Direction::Ingress,
            packets: 0,
            rate: 0.0,
            loss: 0.0,
            flags: 0,
            baseline_mean: 0.0,
            baseline_boundary: 0.0,
        }]);
        assert_eq!(&frame[8..24], b"a_name_much_long");
    }

    #[test]
    fn the_tracker_reports_the_rate_of_the_packets_added_since_the_last_read() {
        let a = InterfaceStats::new("eth0", Direction::Ingress, true);
        let mut tracker = InterfaceTracker::new(vec![a.clone()]);
        a.add_packets(500);
        std::thread::sleep(Duration::from_millis(100));
        let first = tracker.read();
        assert_eq!(first[0].packets, 500);
        assert!(first[0].rate > 1000.0);
        let second = tracker.read();
        assert_eq!(second[0].packets, 500);
        assert_eq!(second[0].rate, 0.0);
    }

    #[test]
    fn loss_is_the_dropped_share_of_one_interface_and_not_of_the_others() {
        let a = InterfaceStats::new("eth0", Direction::Ingress, true);
        let b = InterfaceStats::new("eth1", Direction::Ingress, true);
        let mut tracker = InterfaceTracker::new(vec![a.clone(), b.clone()]);
        a.loss.add(900, 100);
        b.loss.add(1000, 0);
        let readings = tracker.read();
        assert!((readings[0].loss - 0.1).abs() < 1e-9);
        assert_eq!(readings[1].loss, 0.0);
    }

    #[test]
    fn a_kernel_total_replaces_the_count_and_the_rate_follows_the_difference() {
        let a = InterfaceStats::new("eth0", Direction::Ingress, false);
        a.set_packets(1000);
        let mut tracker = InterfaceTracker::new(vec![a.clone()]);
        a.set_packets(1600);
        std::thread::sleep(Duration::from_millis(100));
        let r = tracker.read();
        assert_eq!(r[0].packets, 1600);
        assert!(r[0].rate > 1000.0 && r[0].rate < 7000.0);
    }

    #[test]
    fn an_interface_name_with_a_slash_has_no_index() {
        assert_eq!(ifindex("../etc"), None);
        assert_eq!(ifindex(""), None);
    }

    #[test]
    fn the_loopback_interface_has_an_index() {
        assert!(ifindex("lo").is_some());
    }
}
