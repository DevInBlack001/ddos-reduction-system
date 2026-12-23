//! Receive path loss, shared between the capture threads and analysis.
//!
//! libpcap reports packets the kernel dropped before user space read them.
//! The capture threads add those counts here, and analysis reads the change
//! since a target's last window to get that window's loss ratio.

use std::sync::atomic::{AtomicU64, Ordering};

/// Cumulative received and dropped packet totals across capture threads.
#[derive(Debug, Default)]
pub struct LossMonitor {
    received: AtomicU64,
    dropped: AtomicU64,
}

impl LossMonitor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add packets received and dropped since a thread's previous report.
    pub fn add(&self, received: u64, dropped: u64) {
        self.received.fetch_add(received, Ordering::Relaxed);
        self.dropped.fetch_add(dropped, Ordering::Relaxed);
    }

    /// Current cumulative `(received, dropped)` totals.
    pub fn snapshot(&self) -> (u64, u64) {
        (self.received.load(Ordering::Relaxed), self.dropped.load(Ordering::Relaxed))
    }
}

/// Share of packets lost between two snapshots, 0.0 to 1.0.
pub fn loss_ratio(prev: (u64, u64), now: (u64, u64)) -> f64 {
    let received = now.0.saturating_sub(prev.0);
    let dropped = now.1.saturating_sub(prev.1);
    ratio(dropped, received.saturating_add(dropped))
}

/// Share of a window's packets whose source never reached the histogram.
pub fn shortfall_ratio(counted: u64, seen: u64) -> f64 {
    ratio(counted.saturating_sub(seen), counted)
}

fn ratio(lost: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        (lost as f64 / total as f64).clamp(0.0, 1.0)
    }
}

/// Rate scaled up to account for lost packets, with the factor capped at
/// `max_correction` so a near total loss cannot produce an unbounded rate.
/// A `max_correction` of 1.0 turns the correction off.
pub fn corrected_rate(rate: f64, loss: f64, max_correction: f64) -> f64 {
    let survive = (1.0 - loss).max(f64::EPSILON);
    rate * (1.0 / survive).min(max_correction.max(1.0))
}

/// Whether a window lost enough packets that its entropy and its baseline
/// contribution are unreliable.
pub fn is_lossy(loss: f64, quarantine_ratio: f64) -> bool {
    loss > quarantine_ratio
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_with_no_drops_has_zero_loss() {
        assert_eq!(loss_ratio((100, 0), (300, 0)), 0.0);
    }

    #[test]
    fn loss_is_the_dropped_share_of_everything_the_interface_saw() {
        assert!((loss_ratio((0, 0), (900, 100)) - 0.1).abs() < 1e-9);
    }

    #[test]
    fn a_window_with_no_traffic_has_zero_loss() {
        assert_eq!(loss_ratio((50, 5), (50, 5)), 0.0);
    }

    #[test]
    fn a_reset_counter_never_reports_negative_loss() {
        assert_eq!(loss_ratio((500, 50), (10, 0)), 0.0);
    }

    #[test]
    fn shortfall_is_the_share_of_counted_packets_missing_from_the_histogram() {
        assert!((shortfall_ratio(1000, 750) - 0.25).abs() < 1e-9);
        assert_eq!(shortfall_ratio(1000, 1200), 0.0);
        assert_eq!(shortfall_ratio(0, 0), 0.0);
    }

    #[test]
    fn the_rate_is_scaled_up_by_the_surviving_share() {
        assert!((corrected_rate(900.0, 0.1, 4.0) - 1000.0).abs() < 1e-6);
    }

    #[test]
    fn the_correction_is_capped() {
        assert!((corrected_rate(100.0, 0.99, 4.0) - 400.0).abs() < 1e-9);
    }

    #[test]
    fn a_cap_of_one_disables_the_correction() {
        assert_eq!(corrected_rate(100.0, 0.5, 1.0), 100.0);
    }

    #[test]
    fn a_window_over_the_quarantine_ratio_is_lossy() {
        assert!(is_lossy(0.11, 0.10));
        assert!(!is_lossy(0.10, 0.10));
    }

    #[test]
    fn the_monitor_accumulates_reports_from_several_threads() {
        let m = LossMonitor::new();
        m.add(100, 1);
        m.add(50, 2);
        assert_eq!(m.snapshot(), (150, 3));
    }
}
