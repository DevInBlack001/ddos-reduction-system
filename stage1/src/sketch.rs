//! Bounded source counting: a Count-Min Sketch behind an exact map.
//!
//! A source address is attacker controlled, so a counter keyed by it needs a
//! ceiling. Below the ceiling every key is counted exactly. Above it, new keys
//! go to a Count-Min Sketch and are promoted back into a small heavy hitter
//! set once the sketch says they carry a meaningful share. Memory stays
//! bounded, a heavy source is never lost, and the long tail of one packet
//! sources is summarised as a packet total and a distinct count estimate.

use std::{
    collections::{hash_map::RandomState, HashMap},
    hash::{BuildHasher, Hash},
};

pub const DEFAULT_MAX_EXACT: usize = 65_536;
pub const DEFAULT_SKETCH_WIDTH: usize = 8_192;
pub const DEFAULT_MAX_HEAVY: usize = 1_024;
pub const DEFAULT_PROMOTE_PACKETS: u32 = 64;
const ROWS: usize = 4;

#[derive(Debug)]
pub struct Sketch {
    hashers: Vec<RandomState>,
    cells: Vec<u32>,
    width: usize,
}

impl Sketch {
    pub fn new(width: usize) -> Self {
        let width = width.max(16);
        Self {
            hashers: (0..ROWS).map(|_| RandomState::new()).collect(),
            cells: vec![0; ROWS * width],
            width,
        }
    }

    fn slot<K: Hash>(&self, row: usize, key: &K) -> usize {
        row * self.width + (self.hashers[row].hash_one(key) as usize % self.width)
    }

    /// Add `count` for `key` and return the new estimate (never below the truth).
    pub fn add<K: Hash>(&mut self, key: &K, count: u32) -> u32 {
        let mut estimate = u32::MAX;
        for row in 0..ROWS {
            let i = self.slot(row, key);
            self.cells[i] = self.cells[i].saturating_add(count);
            estimate = estimate.min(self.cells[i]);
        }
        estimate
    }

    /// Distinct keys seen, by linear counting on the first row.
    pub fn distinct_estimate(&self) -> usize {
        let row = &self.cells[..self.width];
        let zeros = row.iter().filter(|c| **c == 0).count();
        if zeros == 0 {
            return self.width * 4;
        }
        let m = self.width as f64;
        (m * (m / zeros as f64).ln()).round() as usize
    }

    pub fn clear(&mut self) {
        self.cells.iter_mut().for_each(|c| *c = 0);
    }
}

/// Where an add landed.
pub struct Overflow {
    /// Packets that went to the sketch and were not promoted.
    pub tail_packets: u64,
    /// Estimated distinct keys among them.
    pub tail_distinct: usize,
}

#[derive(Debug)]
pub struct BoundedCounts<K> {
    counts: HashMap<K, u32>,
    heavy: HashMap<K, u32>,
    sketch: Sketch,
    tail_packets: u64,
    max_exact: usize,
    max_heavy: usize,
    promote_at: u32,
}

impl<K: Eq + Hash + Copy> BoundedCounts<K> {
    pub fn new(max_exact: usize, sketch_width: usize, max_heavy: usize, promote_at: u32) -> Self {
        Self {
            counts: HashMap::new(),
            heavy: HashMap::new(),
            sketch: Sketch::new(sketch_width),
            tail_packets: 0,
            max_exact: max_exact.max(1),
            max_heavy,
            promote_at: promote_at.max(1),
        }
    }

    pub fn add(&mut self, key: K, count: u32) {
        if count == 0 {
            return;
        }
        if let Some(c) = self.counts.get_mut(&key) {
            *c += count;
            return;
        }
        if let Some(c) = self.heavy.get_mut(&key) {
            *c += count;
            return;
        }
        if self.counts.len() < self.max_exact {
            self.counts.insert(key, count);
            return;
        }
        let estimate = self.sketch.add(&key, count);
        // Collisions add roughly the tail's average cell load to every
        // estimate, so a key must clear that noise by a wide margin.
        let noise = (self.tail_packets / self.sketch.width as u64).saturating_mul(3);
        if estimate >= self.promote_at
            && estimate as u64 > noise
            && self.heavy.len() < self.max_heavy
        {
            // The estimate already holds this key's earlier packets, so they
            // leave the tail total when the key moves to the heavy set.
            self.heavy.insert(key, estimate);
            self.tail_packets = self.tail_packets.saturating_sub((estimate - count) as u64);
            return;
        }
        self.tail_packets += count as u64;
    }

    /// Exact and heavy entries, plus the tail summary.
    pub fn entries(&self) -> impl Iterator<Item = (&K, &u32)> {
        self.counts.iter().chain(self.heavy.iter())
    }

    pub fn tail(&self) -> Overflow {
        let named = self.heavy.len();
        let distinct = self.sketch.distinct_estimate().saturating_sub(named);
        Overflow {
            tail_packets: self.tail_packets,
            tail_distinct: if self.tail_packets > 0 {
                distinct.max(1).min(self.tail_packets as usize)
            } else {
                0
            },
        }
    }

    pub fn busiest(&self) -> Option<(K, u32)> {
        self.entries().map(|(k, c)| (*k, *c)).max_by_key(|(_, c)| *c)
    }

    pub fn overflowed(&self) -> bool {
        self.tail_packets > 0 || !self.heavy.is_empty()
    }

    pub fn clear(&mut self) {
        self.counts.clear();
        self.heavy.clear();
        self.sketch.clear();
        self.tail_packets = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> BoundedCounts<u32> {
        BoundedCounts::new(100, 1024, 8, 20)
    }

    #[test]
    fn keys_under_the_ceiling_are_counted_exactly() {
        let mut c = small();
        for k in 0..50u32 {
            c.add(k, 3);
        }
        assert_eq!(c.entries().count(), 50);
        assert!(!c.overflowed());
    }

    #[test]
    fn a_flood_of_new_keys_does_not_grow_the_exact_map() {
        let mut c = small();
        for k in 0..100_000u32 {
            c.add(k, 1);
        }
        assert_eq!(c.entries().count(), 100);
        assert_eq!(c.tail().tail_packets, 99_900);
    }

    #[test]
    fn the_distinct_estimate_tracks_the_tail_size() {
        let mut c = BoundedCounts::new(10, 8192, 8, 1000);
        for k in 0..5_000u32 {
            c.add(k, 1);
        }
        let d = c.tail().tail_distinct as f64;
        assert!((d - 4_990.0).abs() / 4_990.0 < 0.1, "estimate {d}");
    }

    #[test]
    fn a_heavy_source_arriving_after_the_map_is_full_is_still_found() {
        let mut c = small();
        for k in 0..1_000u32 {
            c.add(k, 1);
        }
        for _ in 0..500 {
            c.add(9_999_999, 1);
        }
        let (key, count) = c.busiest().unwrap();
        assert_eq!(key, 9_999_999);
        assert!(count >= 500, "count {count}");
    }

    #[test]
    fn promotion_moves_earlier_packets_out_of_the_tail() {
        let mut c = small();
        for k in 0..100u32 {
            c.add(k, 1);
        }
        for _ in 0..40 {
            c.add(7_777, 1);
        }
        let total: u64 = c.entries().map(|(_, n)| *n as u64).sum::<u64>() + c.tail().tail_packets;
        assert!(total >= 140 && total <= 145, "total {total}");
    }

    #[test]
    fn clearing_resets_every_part() {
        let mut c = small();
        for k in 0..1_000u32 {
            c.add(k, 1);
        }
        c.clear();
        assert_eq!(c.entries().count(), 0);
        assert_eq!(c.tail().tail_packets, 0);
        assert_eq!(c.tail().tail_distinct, 0);
    }
}
