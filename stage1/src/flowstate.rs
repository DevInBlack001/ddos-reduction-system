//! Per host flow state for one window: how many flows, how many are new, how
//! many have lived a long time.
//!
//! Flows are reduced to a slot number by `flow_slot()` in the common crate, so
//! the table has a fixed size set by `--flow-slots` however many addresses or
//! ports a flood uses. Two flows that share a slot count as one; the estimate
//! saturates near `slots * ln(slots)` and does not grow without limit.

/// Most windows an age can count.
const AGE_CAP: u8 = u8::MAX;

/// Values for one closed window.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct FlowWindow {
    /// Estimated distinct flows active in the window.
    pub flow_count: f64,
    /// `flow_count` per packet, at most 1.
    pub flow_density: f64,
    /// Share of active flows that were already alive before this window.
    pub persistence: f64,
    /// Share of active flows alive for at least the long age.
    pub long_lived_share: f64,
}

#[derive(Debug)]
pub struct FlowTable {
    /// Windows since each slot became active, 0 when the slot is not alive.
    age: Vec<u8>,
    /// Windows the slot has been silent since it was last active.
    idle: Vec<u8>,
    /// Marks set during the current window.
    active: Vec<bool>,
    active_count: usize,
}

impl FlowTable {
    pub fn new(slots: usize) -> Self {
        let slots = slots.max(1);
        Self {
            age: vec![0; slots],
            idle: vec![0; slots],
            active: vec![false; slots],
            active_count: 0,
        }
    }

    pub fn slots(&self) -> usize {
        self.age.len()
    }

    /// Mark a slot active in the current window. A slot past the table is
    /// ignored, which keeps a mismatched slot count from panicking.
    pub fn mark(&mut self, slot: usize) {
        if let Some(a) = self.active.get_mut(slot) {
            if !*a {
                *a = true;
                self.active_count += 1;
            }
        }
    }

    /// Close the window: compute the values, age every slot, clear the marks.
    /// `packets` is the window's ingress packet count, `idle_windows` how many
    /// silent windows a flow survives, `long_age` the age that counts as long
    /// lived.
    pub fn close_window(&mut self, packets: u64, idle_windows: u32, long_age: u32) -> FlowWindow {
        let idle_windows = idle_windows.min(AGE_CAP as u32) as u8;
        let long_age = long_age.clamp(1, AGE_CAP as u32) as u8;
        let mut carried = 0usize;
        let mut long_lived = 0usize;

        for i in 0..self.age.len() {
            if self.active[i] {
                if self.age[i] > 0 {
                    carried += 1;
                }
                self.age[i] = self.age[i].saturating_add(1).min(AGE_CAP);
                self.idle[i] = 0;
                if self.age[i] >= long_age {
                    long_lived += 1;
                }
                self.active[i] = false;
            } else if self.age[i] > 0 {
                self.idle[i] = self.idle[i].saturating_add(1);
                if self.idle[i] > idle_windows {
                    self.age[i] = 0;
                    self.idle[i] = 0;
                } else {
                    self.age[i] = self.age[i].saturating_add(1).min(AGE_CAP);
                }
            }
        }

        let active = self.active_count;
        self.active_count = 0;
        if active == 0 {
            return FlowWindow::default();
        }
        let flow_count = linear_count(active, self.age.len());
        let flow_density = if packets > 0 {
            (flow_count / packets as f64).min(1.0)
        } else {
            0.0
        };
        FlowWindow {
            flow_count,
            flow_density,
            persistence: carried as f64 / active as f64,
            long_lived_share: long_lived as f64 / active as f64,
        }
    }
}

/// Distinct keys estimated from the number of occupied slots out of `slots`.
/// A full table returns the value the estimate would take with one slot empty.
fn linear_count(occupied: usize, slots: usize) -> f64 {
    let m = slots as f64;
    let empty = (slots - occupied.min(slots)).max(1) as f64;
    m * (m / empty).ln()
}

/// An address in the 16 byte form the kernel backend uses, IPv4 mapped.
pub fn addr16(ip: &std::net::IpAddr) -> ddos_stage1_common::Addr {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => v6.octets(),
    }
}

/// Slot of one packet's flow toward `victim`, the same function the kernel
/// program applies.
pub fn slot_of(
    victim: &std::net::IpAddr,
    source: &std::net::IpAddr,
    source_port: u16,
    dest_port: u16,
    proto: u8,
    seed: u64,
    slots: u32,
) -> usize {
    ddos_stage1_common::flow_slot(
        &addr16(victim),
        &addr16(source),
        source_port,
        dest_port,
        proto,
        seed,
        slots.max(1),
    ) as usize
}

/// A random seed for the slot hash, drawn once when the sensor starts.
pub fn random_seed() -> u64 {
    use std::hash::BuildHasher;
    std::collections::hash_map::RandomState::new().hash_one(0x464C_4F44u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mark_all(t: &mut FlowTable, slots: &[usize]) {
        for s in slots {
            t.mark(*s);
        }
    }

    #[test]
    fn an_empty_window_reports_zero_for_every_value() {
        let mut t = FlowTable::new(1024);
        assert_eq!(t.close_window(0, 3, 30), FlowWindow::default());
    }

    #[test]
    fn the_flow_count_tracks_the_number_of_active_slots() {
        let mut t = FlowTable::new(16_384);
        for s in 0..500 {
            t.mark(s);
        }
        let w = t.close_window(500, 3, 30);
        assert!((w.flow_count - 500.0).abs() < 10.0, "{}", w.flow_count);
    }

    #[test]
    fn marking_one_slot_twice_counts_it_once() {
        let mut t = FlowTable::new(1024);
        t.mark(7);
        t.mark(7);
        let w = t.close_window(2, 3, 30);
        assert!((w.flow_count - 1.0).abs() < 0.01);
    }

    #[test]
    fn a_slot_past_the_table_is_ignored() {
        let mut t = FlowTable::new(8);
        t.mark(8);
        t.mark(9000);
        assert_eq!(t.close_window(2, 3, 30), FlowWindow::default());
    }

    #[test]
    fn a_full_table_estimate_stays_finite() {
        let mut t = FlowTable::new(64);
        for s in 0..64 {
            t.mark(s);
        }
        let w = t.close_window(1000, 3, 30);
        assert!(w.flow_count.is_finite() && w.flow_count > 64.0);
    }

    #[test]
    fn density_is_flows_per_packet_and_never_above_one() {
        let mut t = FlowTable::new(16_384);
        for s in 0..100 {
            t.mark(s);
        }
        let heavy = t.close_window(10_000, 3, 30);
        assert!(heavy.flow_density < 0.02);
        for s in 0..100 {
            t.mark(s);
        }
        let sparse = t.close_window(10, 3, 30);
        assert_eq!(sparse.flow_density, 1.0);
    }

    #[test]
    fn a_first_window_has_no_persistence() {
        let mut t = FlowTable::new(1024);
        mark_all(&mut t, &[1, 2, 3]);
        assert_eq!(t.close_window(3, 3, 30).persistence, 0.0);
    }

    #[test]
    fn flows_seen_again_in_the_next_window_count_as_persistent() {
        let mut t = FlowTable::new(1024);
        mark_all(&mut t, &[1, 2, 3, 4]);
        t.close_window(4, 3, 30);
        mark_all(&mut t, &[1, 2, 10, 11]);
        let w = t.close_window(4, 3, 30);
        assert!((w.persistence - 0.5).abs() < 1e-9);
    }

    #[test]
    fn a_flow_that_pauses_within_the_idle_tolerance_keeps_its_age() {
        let mut t = FlowTable::new(1024);
        t.mark(5);
        t.close_window(1, 3, 30);
        t.close_window(0, 3, 30);
        t.close_window(0, 3, 30);
        t.mark(5);
        let w = t.close_window(1, 3, 30);
        assert_eq!(w.persistence, 1.0);
    }

    #[test]
    fn a_flow_silent_past_the_idle_tolerance_starts_over() {
        let mut t = FlowTable::new(1024);
        t.mark(5);
        t.close_window(1, 2, 30);
        for _ in 0..3 {
            t.close_window(0, 2, 30);
        }
        t.mark(5);
        let w = t.close_window(1, 2, 30);
        assert_eq!(w.persistence, 0.0);
    }

    #[test]
    fn a_flow_becomes_long_lived_once_it_reaches_the_long_age() {
        let mut t = FlowTable::new(1024);
        let mut last = FlowWindow::default();
        for _ in 0..5 {
            t.mark(9);
            last = t.close_window(1, 3, 5);
        }
        assert_eq!(last.long_lived_share, 1.0);
        let mut t = FlowTable::new(1024);
        for _ in 0..4 {
            t.mark(9);
            last = t.close_window(1, 3, 5);
        }
        assert_eq!(last.long_lived_share, 0.0);
    }

    #[test]
    fn a_flow_with_a_packet_every_fifteen_windows_reaches_long_age_at_the_default_tolerance() {
        let idle = crate::state::DEFAULT_FLOW_IDLE_WINDOWS;
        let mut t = FlowTable::new(1024);
        for _ in 0..4 {
            t.mark(9);
            t.close_window(1, idle, 30);
            for _ in 0..14 {
                t.close_window(0, idle, 30);
            }
        }
        t.mark(9);
        let last = t.close_window(1, idle, 30);
        assert_eq!(last.long_lived_share, 1.0);
        assert_eq!(last.persistence, 1.0);
    }

    #[test]
    fn many_new_flows_each_window_keep_persistence_and_age_low() {
        let mut t = FlowTable::new(16_384);
        let mut last = FlowWindow::default();
        for w in 0..10usize {
            for s in 0..200 {
                t.mark(w * 200 + s);
            }
            last = t.close_window(200, 3, 5);
        }
        assert_eq!(last.persistence, 0.0);
        assert_eq!(last.long_lived_share, 0.0);
        assert!(last.flow_density > 0.9);
    }

    #[test]
    fn the_table_size_never_changes_whatever_is_marked() {
        let mut t = FlowTable::new(256);
        for s in 0..100_000 {
            t.mark(s);
        }
        t.close_window(100_000, 3, 30);
        assert_eq!(t.slots(), 256);
    }

    #[test]
    fn an_ipv4_address_maps_to_the_same_bytes_the_kernel_backend_uses() {
        let ip: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        assert_eq!(addr16(&ip), ddos_stage1_common::v4_mapped([198, 51, 100, 7]));
    }

    #[test]
    fn the_user_space_slot_matches_the_shared_hash() {
        let v: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let s: std::net::IpAddr = "198.51.100.7".parse().unwrap();
        let direct = ddos_stage1_common::flow_slot(
            &ddos_stage1_common::v4_mapped([192, 0, 2, 1]),
            &ddos_stage1_common::v4_mapped([198, 51, 100, 7]),
            4000, 443, 6, 11, 1000,
        ) as usize;
        assert_eq!(slot_of(&v, &s, 4000, 443, 6, 11, 1000), direct);
    }

    #[test]
    fn two_seeds_drawn_in_one_run_differ() {
        assert_ne!(random_seed(), random_seed());
    }
}
