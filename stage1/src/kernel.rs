//! The user space half of the kernel capture backend.
//!
//! Loads the compiled programs, attaches them, and drains their maps once per
//! window. Nothing here decides anything: it turns map contents into the same
//! per window figures the pcap backend produces, and the detection code
//! consumes them unchanged.
//!
//! The object is loaded from disk at runtime rather than embedded, so the
//! sensor still builds on a machine with no eBPF toolchain. See
//! scripts/build-ebpf.sh.

use aya::{
    maps::{Array, LpmTrie, MapData, PerCpuArray, PerCpuHashMap},
    programs::{tc, SchedClassifier, TcAttachType, Xdp, XdpMode},
    Ebpf, EbpfLoader,
};
use ddos_stage1_common::{Addr, Counters, FingerprintKey, FlowKey, FlowSlotKey, PortKey, SourceKey, TtlKey};
use log::{info, warn};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::VictimTargets;

/// Where the object is installed by default. Overridable so a development
/// build can point at the one in the build directory.
pub const DEFAULT_OBJECT_PATH: &str = "/usr/local/lib/ddos_stage1/ddos-stage1.o";

/// Defaults matching the compiled object, sized for a modest gateway.
pub const DEFAULT_MAX_SOURCES: u32 = 65_536;
pub const DEFAULT_MAX_FLOWS: u32 = 8_192;
pub const DEFAULT_MAX_PROTECTED_HOSTS: u32 = 256;
pub const DEFAULT_MAX_PORT_ENTRIES: u32 = 262_144;
/// V16: (host, flow slot) pairs tracked per window. A starting point, set with
/// `--max-flow-entries`.
pub const DEFAULT_MAX_FLOW_ENTRIES: u32 = 262_144;
/// Interfaces per side. A starting point, set with `--max-interfaces`.
pub const DEFAULT_MAX_INTERFACES: u32 = 32;
/// Highest value `--max-interfaces` accepts. Both sides together stay within the
/// 16 bit payload length of an interface report, and Stage 2 accepts twice this
/// many records.
pub const MAX_INTERFACES_CEILING: u32 = 256;

/// How large the kernel maps are made at load time.
///
/// The object carries defaults, but a deployment with more hosts, more
/// concurrent sources, or simply more memory should not need a rebuilt object
/// to use them, so user space sets the sizes before loading.
#[derive(Debug, Clone, Copy)]
pub struct MapSizes {
    /// Distinct source addresses tracked per window, across all hosts.
    pub sources: u32,
    /// Distinct flows tracked per window. Fills before `sources` does.
    pub flows: u32,
    /// Protected hosts. Sizes the counter map and the prefix trie together.
    pub protected_hosts: u32,
    /// Distinct (host, source port) pairs tracked per window. A flood that
    /// randomizes source ports on one host can use the whole 65,536 port range
    /// there, so a handful of hosts need more than one host's worth.
    pub ports: u32,
    /// Cells per row of the source Count-Min Sketch (four rows).
    pub sketch_width: u32,
    /// Packets that promote a source from the sketch to the exact heavy set.
    pub sketch_promote: u32,
    /// Interfaces counted per side. Sizes the two per interface counter maps.
    pub interfaces: u32,
    /// V16: flow slots per host. Must equal the analysis `--flow-slots`.
    pub flow_slots: u32,
    /// V16: (host, flow slot) pairs the flow slot histogram can hold.
    pub flow_entries: u32,
}

/// Capacity of the exact heavy source set, fixed in the object.
const HEAVY_ENTRIES: u32 = 1_024;

/// Distinct TTL values and fingerprint buckets one host can produce.
const TTL_VALUES_PER_HOST: u64 = 256;
const FINGERPRINT_BUCKETS_PER_HOST: u64 = 64;

impl Default for MapSizes {
    fn default() -> Self {
        Self {
            sources: DEFAULT_MAX_SOURCES,
            flows: DEFAULT_MAX_FLOWS,
            protected_hosts: DEFAULT_MAX_PROTECTED_HOSTS,
            ports: DEFAULT_MAX_PORT_ENTRIES,
            sketch_width: crate::sketch::DEFAULT_SKETCH_WIDTH as u32,
            sketch_promote: crate::sketch::DEFAULT_PROMOTE_PACKETS,
            interfaces: DEFAULT_MAX_INTERFACES,
            flow_slots: crate::state::DEFAULT_FLOW_SLOTS,
            flow_entries: DEFAULT_MAX_FLOW_ENTRIES,
        }
    }
}

impl MapSizes {
    /// Entries for the TTL histogram. Keyed by host and TTL, so one host can
    /// fill 256 of them; sized for every protected host to do so.
    pub fn ttls(&self) -> u32 {
        (self.protected_hosts as u64 * TTL_VALUES_PER_HOST).min(u32::MAX as u64) as u32
    }

    /// Entries for the fingerprint histogram, sized the same way.
    pub fn fingerprints(&self) -> u32 {
        (self.protected_hosts as u64 * FINGERPRINT_BUCKETS_PER_HOST).min(u32::MAX as u64) as u32
    }

    /// Rough locked memory, for the log line.
    ///
    /// Per CPU maps hold one value per possible CPU, so the value side scales
    /// with core count while the key side does not. Close enough to tell an
    /// operator whether a chosen size is megabytes or gigabytes.
    fn approx_bytes(&self) -> u64 {
        let cpus = num_cpus() as u64;
        let sources = self.sources as u64 * (32 + 8 * cpus);
        let flows = self.flows as u64 * (40 + 8 * cpus);
        let counters = self.protected_hosts as u64 * (16 + 64 * cpus);
        let trie = self.protected_hosts as u64 * 24;
        let ports = self.ports as u64 * (24 + 8 * cpus);
        let ttls = self.ttls() as u64 * (24 + 8 * cpus);
        let fingerprints = self.fingerprints() as u64 * (24 + 8 * cpus);
        let flow_slots = self.flow_entries as u64 * (24 + 8 * cpus);
        let sketch = self.sketch_cells() * 8 * cpus;
        let heavy = HEAVY_ENTRIES as u64 * (32 + 8 * cpus);
        sources + flows + counters + trie + ports + ttls + fingerprints + flow_slots + sketch + heavy
    }

    /// Cells in the whole sketch, all rows.
    pub fn sketch_cells(&self) -> u64 {
        self.sketch_width as u64 * ddos_stage1_common::SKETCH_ROWS as u64
    }
}

/// The peak of one drain's distinct entries over a status interval. A status
/// line compares this against a map's capacity, so it must be a per drain
/// figure and not a sum over the interval's drains.
fn peak(current: u64, this_drain: u64) -> u64 {
    current.max(this_drain)
}

#[cfg(test)]
mod size_tests {
    use super::*;

    #[test]
    fn the_ttl_and_fingerprint_maps_scale_with_the_protected_host_count() {
        let sizes = MapSizes { protected_hosts: 6, ..MapSizes::default() };
        assert_eq!(sizes.ttls(), 6 * 256);
        assert_eq!(sizes.fingerprints(), 6 * 64);
    }

    #[test]
    fn the_flow_slot_map_has_its_own_documented_size() {
        let sizes = MapSizes::default();
        assert_eq!(sizes.flow_entries, DEFAULT_MAX_FLOW_ENTRIES);
        assert_eq!(sizes.flow_slots, crate::state::DEFAULT_FLOW_SLOTS);
    }

    #[test]
    fn a_huge_host_count_does_not_overflow_the_map_sizes() {
        let sizes = MapSizes { protected_hosts: u32::MAX, ..MapSizes::default() };
        assert_eq!(sizes.ttls(), u32::MAX);
        assert_eq!(sizes.fingerprints(), u32::MAX);
    }

    #[test]
    fn the_default_port_map_holds_more_than_one_hosts_port_range() {
        assert!(MapSizes::default().ports > 65_536);
    }

    #[test]
    fn linear_counting_recovers_a_known_distinct_count() {
        // 5,000 keys in 8,192 cells leaves about 4,500 cells occupied.
        let width = 8_192usize;
        let used = (width as f64 * (1.0 - (-5_000.0 / width as f64).exp())).round() as usize;
        let est = linear_count(used, width) as f64;
        assert!((est - 5_000.0).abs() / 5_000.0 < 0.02, "estimate {est}");
    }

    #[test]
    fn a_full_row_reports_a_saturated_estimate() {
        assert_eq!(linear_count(100, 100), 400);
        assert_eq!(linear_count(0, 100), 0);
    }

    #[test]
    fn the_peak_keeps_the_largest_single_drain_and_not_a_running_sum() {
        let mut p = 0;
        for drain in [10, 40, 25] {
            p = peak(p, drain);
        }
        assert_eq!(p, 40);
    }
}

/// Distinct keys implied by `used` occupied cells out of `width`, by linear
/// counting. A full row means the estimate has saturated, so it reports a
/// multiple of the width instead of infinity.
fn linear_count(used: usize, width: usize) -> usize {
    if width == 0 {
        return 0;
    }
    if used >= width {
        return width * 4;
    }
    let m = width as f64;
    (m * (m / (width - used) as f64).ln()).round() as usize
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
}

/// One window's worth of observations for a single protected host, drained
/// from the maps.
///
/// This is deliberately the same shape the pcap backend arrives at by counting
/// packets itself, so the analysis code cannot tell which backend produced it.
#[derive(Debug, Default, Clone)]
pub struct WindowSample {
    pub ingress_packets: u64,
    pub egress_packets: u64,
    pub tcp: u64,
    pub udp: u64,
    pub icmp: u64,
    pub sctp: u64,
    pub gre: u64,
    pub esp: u64,
    pub other: u64,
    /// Packets per source address, which entropy is computed from.
    pub sources: HashMap<IpAddr, u64>,
    /// Packet counts per flow, for the dashboard.
    pub flows: HashMap<(IpAddr, IpAddr, u16, u8), u64>,
    /// V7: packets per source port, which port entropy is computed from.
    pub ports: HashMap<u16, u64>,
    /// V7: packets per TTL value, which TTL variance is computed from.
    pub ttls: HashMap<u8, u64>,
    /// V7: SYNs per TCP fingerprint bucket, which fingerprint diversity is
    /// computed from. Only SYNs are counted, so a window with no new TCP
    /// connections legitimately has none of these.
    pub fingerprints: HashMap<u8, u64>,
    /// V16: packets per flow slot. Only the set of active slots is used.
    pub flow_slots: HashMap<u16, u64>,
    /// V16: TCP connection attempts and teardowns this window.
    pub tcp_syn: u64,
    pub tcp_teardown: u64,
    /// V13: packets from sources the exact map had no room for and the sketch
    /// did not promote, and an estimate of how many distinct sources sent them.
    pub source_tail_packets: u64,
    pub source_tail_distinct: usize,
}

/// Owns the loaded programs and their maps for the life of the process.
///
/// Dropping this detaches everything, which is why it is held rather than
/// leaked after attaching.
pub struct KernelCapture {
    ebpf: Ebpf,
    /// Kept so the egress qdisc can be removed on the way out if this created
    /// it. Attaching TC needs a clsact qdisc present on the interface.
    egress_interfaces: Vec<String>,
    ingress: Vec<String>,
    /// Per interface counters filled from IFACE_IN and IFACE_OUT, with the
    /// interface index each one is keyed by.
    interface_stats: Vec<(std::sync::Arc<crate::interface_readings::InterfaceStats>, u32)>,
    /// The sizes the maps were created with, for reporting how full they are.
    sizes: MapSizes,
    stats: DrainStats,
    last_status: std::time::Instant,
    /// Sketch epoch the kernel is writing this window. Starts at 1, matching
    /// what `populate_sketch` wrote, because a zero cell would read as current.
    epoch: u32,
}

/// What the last status interval saw.
///
/// The pcap backend logs captured and forwarded counts every few seconds, and
/// that is how a gap between what arrived and what was analysed gets noticed.
/// Without an equivalent here a quiet network and a backend that has stopped
/// counting look identical.
#[derive(Default)]
struct DrainStats {
    ingress_packets: u64,
    egress_packets: u64,
    /// Distinct source addresses drained. Worth watching because the key is
    /// attacker controlled: a randomized source flood fills `SOURCES`, after
    /// which entropy is computed from a truncated histogram. Memory stays
    /// bounded, but the measurement degrades silently.
    source_entries: u64,
    flow_entries: u64,
    /// V7: peak occupancy of PORT_HIST / TTL_HIST / FINGERPRINT_HIST in one
    /// drain. Their key space is bounded per host (65,536 ports, 256 TTLs, 64
    /// buckets), but the maps are shared across hosts, so traffic aimed at one
    /// host can use entries the others need. They are sized from the host count
    /// and warned about when full.
    port_entries: u64,
    ttl_entries: u64,
    fingerprint_entries: u64,
    flow_slot_entries: u64,
    drains: u64,
    errors: u64,
}

/// How often to log the status line, matching the pcap backend.
const STATUS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

impl KernelCapture {
    /// Load the object, populate the protected host set, and attach both
    /// programs.
    ///
    /// `egress` is optional: without it the drop measurement is unavailable,
    /// exactly as it is on the pcap backend.
    pub fn load(
        object_path: &str,
        ingress: &[String],
        egress: &[String],
        interface_stats: &[std::sync::Arc<crate::interface_readings::InterfaceStats>],
        targets: &VictimTargets,
        exclude_ips: &[IpAddr],
        sizes: MapSizes,
    ) -> Result<Self, String> {
        // Checked before loading, because aya reports a missing file the same
        // way it reports a malformed one and the two need different fixes.
        match std::fs::metadata(object_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(format!(
                    "no eBPF object at '{object_path}'. Build and install it with \
                     scripts/build-ebpf.sh, or point --bpf-object at one"
                ));
            }
            Err(e) => return Err(format!("cannot read '{object_path}': {e}")),
            Ok(m) if m.len() == 0 => {
                return Err(format!("'{object_path}' is empty, so a build wrote nothing"))
            }
            Ok(_) => {}
        }

        info!(
            "Kernel: map sizes | sources={} | flows={} | protected hosts={} | ports={} | ttls={} \
             | fingerprints={} | flow slots={} | locked memory ~{} MiB",
            sizes.sources,
            sizes.flows,
            sizes.protected_hosts,
            sizes.ports,
            sizes.ttls(),
            sizes.fingerprints(),
            sizes.flow_entries,
            sizes.approx_bytes() / (1024 * 1024)
        );

        // Sizes are applied before the load, because a BPF map's capacity is
        // fixed when the kernel creates it. Overriding here rather than in the
        // object means a larger deployment needs a flag, not a rebuild.
        let mut ebpf = EbpfLoader::new()
            .map_max_entries("SOURCES", sizes.sources)
            .map_max_entries("FLOWS", sizes.flows)
            .map_max_entries("PORT_HIST", sizes.ports)
            .map_max_entries("TTL_HIST", sizes.ttls())
            .map_max_entries("FINGERPRINT_HIST", sizes.fingerprints())
            .map_max_entries("FLOW_HIST", sizes.flow_entries)
            .map_max_entries("SKETCH", sizes.sketch_cells() as u32)
            .map_max_entries("TAIL_BY_VICTIM", sizes.protected_hosts)
            .map_max_entries("COUNTERS", sizes.protected_hosts)
            .map_max_entries("PROTECTED", sizes.protected_hosts)
            // Exclusions are operator specified, always a small subset of the
            // protected hosts they carve an address out of, so the same
            // sizing knob covers both rather than adding another flag.
            .map_max_entries("EXCLUDED", sizes.protected_hosts)
            .map_max_entries("IFACE_IN", sizes.interfaces)
            .map_max_entries("IFACE_OUT", sizes.interfaces)
            .load_file(object_path)
            .map_err(|e| format!("failed to load '{object_path}': {}", error_chain(&e)))?;

        Self::populate_targets(&mut ebpf, targets)?;
        Self::populate_excluded(&mut ebpf, exclude_ips)?;
        Self::populate_sketch(&mut ebpf, sizes)?;
        Self::populate_flow_config(&mut ebpf, sizes)?;

        // XDP first. A driver without native support falls back to the generic
        // hook, which is slower but still correct, so this is worth trying
        // rather than refusing to start.
        let program: &mut Xdp = ebpf
            .program_mut("ingress")
            .ok_or("object has no 'ingress' program")?
            .try_into()
            .map_err(|e| format!("'ingress' is not an XDP program: {}", error_chain(&e)))?;
        program
            .load()
            .map_err(|e| format!("verifier rejected 'ingress': {}", error_chain(&e)))?;

        // Driver mode is tried explicitly rather than letting the kernel
        // choose, so the log says which one is actually in use. The same
        // program attaches to every ingress interface and all of them fill
        // the same maps, which is what merges their traffic.
        for iface in ingress {
            let ingress_c = iface_cstring(iface)?;
            match program.attach(ingress_c.as_c_str(), XdpMode::Driver) {
                Ok(_) => info!("Kernel: XDP attached to '{iface}' in driver mode"),
                Err(_) => {
                    program
                        .attach(ingress_c.as_c_str(), XdpMode::Skb)
                        .map_err(|e| {
                            format!("could not attach XDP to '{iface}': {}", error_chain(&e))
                        })?;
                    warn!(
                        "Kernel: '{iface}' has no native XDP support, using generic mode. \
                         This still works but costs more per packet than the driver hook."
                    );
                }
            }
        }

        let mut egress_interfaces = Vec::new();
        if !egress.is_empty() {
            let program: &mut SchedClassifier = ebpf
                .program_mut("egress")
                .ok_or("object has no 'egress' program")?
                .try_into()
                .map_err(|e| format!("'egress' is not a classifier: {}", error_chain(&e)))?;
            program
                .load()
                .map_err(|e| format!("verifier rejected 'egress': {}", error_chain(&e)))?;
            for iface in egress {
                // TC needs a clsact qdisc. Adding one that already exists is
                // an error worth ignoring, not a failure.
                let iface_c = iface_cstring(iface)?;
                let _ = tc::qdisc_add_clsact(iface_c.as_c_str());
                program
                    .attach(iface_c.as_c_str(), TcAttachType::Egress)
                    .map_err(|e| format!("could not attach TC to '{iface}': {}", error_chain(&e)))?;
                info!("Kernel: TC attached to '{iface}' for drop measurement");
                egress_interfaces.push(iface.clone());
            }
        }

        let mut tracked = Vec::new();
        for stats in interface_stats {
            match crate::interface_readings::ifindex(&stats.name) {
                Some(index) => tracked.push((stats.clone(), index)),
                None => warn!("Kernel: no interface index for '{}', its readings stay at zero", stats.name),
            }
        }

        Ok(Self {
            ebpf,
            egress_interfaces,
            interface_stats: tracked,
            ingress: ingress.to_vec(),
            sizes,
            stats: DrainStats::default(),
            last_status: std::time::Instant::now(),
            epoch: 1,
        })
    }

    /// Log what the last interval drained, on the same cadence the pcap
    /// backend uses. Called from the analysis loop after each drain.
    pub fn log_status_if_due(&mut self) {
        if self.last_status.elapsed() < STATUS_INTERVAL {
            return;
        }
        let s = &self.stats;
        let fill = (s.source_entries as f64 / self.sizes.sources as f64) * 100.0;
        info!(
            "Kernel: status | interface={} | ingress={} | egress={} | sources={} ({:.1}% of map) \
             | flows={} | ports={} | ttls={} | fingerprints={} | flow slots={} | drains={} | errors={}",
            self.ingress.join(","),
            s.ingress_packets,
            s.egress_packets,
            s.source_entries,
            fill,
            s.flow_entries,
            s.port_entries,
            s.ttl_entries,
            s.fingerprint_entries,
            s.flow_slot_entries,
            s.drains,
            s.errors,
        );
        // A full source map is expected under a wide flood. The sketch covers
        // the sources past it, so this is informational.
        for (name, used, capacity) in [
            ("port", s.port_entries, self.sizes.ports),
            ("TTL", s.ttl_entries, self.sizes.ttls()),
            ("fingerprint", s.fingerprint_entries, self.sizes.fingerprints()),
            ("flow slot", s.flow_slot_entries, self.sizes.flow_entries),
        ] {
            if used >= capacity as u64 {
                warn!(
                    "Kernel: the {name} map is full, so the {name} feature is computed from a \
                     partial view. Raise the map size or protect fewer hosts."
                );
            }
        }
        if s.source_entries >= self.sizes.sources as u64 {
            info!(
                "Kernel: the exact source table is full, so further sources are \
                 summarised by the sketch. Raise --max-sources for more exact counts."
            );
        }
        self.stats = DrainStats::default();
        self.last_status = std::time::Instant::now();
    }

    /// Fill the prefix trie the programs consult to decide whether a packet is
    /// worth counting.
    ///
    /// An address list becomes full length prefixes, a subnet becomes one
    /// entry, so the kernel side needs no notion of which mode is in use.
    fn populate_targets(ebpf: &mut Ebpf, targets: &VictimTargets) -> Result<(), String> {
        let mut trie: LpmTrie<&mut MapData, Addr, u8> = ebpf
            .map_mut("PROTECTED")
            .ok_or("object has no 'PROTECTED' map")?
            .try_into()
            .map_err(|e| format!("'PROTECTED' is not an LPM trie: {}", error_chain(&e)))?;

        let entries: Vec<(Addr, u32)> = match targets {
            VictimTargets::List(ips) => ips.iter().map(|ip| (to_addr(*ip), 128)).collect(),
            VictimTargets::Subnet { ip, prefix } => {
                // An IPv4 prefix shifts by 96 bits once the address is stored
                // in its mapped form.
                let bits = match ip {
                    IpAddr::V4(_) => 96 + *prefix as u32,
                    IpAddr::V6(_) => *prefix as u32,
                };
                vec![(to_addr(*ip), bits)]
            }
        };

        for (addr, prefix_len) in &entries {
            let key = aya::maps::lpm_trie::Key::new(*prefix_len, *addr);
            trie.insert(&key, &1u8, 0)
                .map_err(|e| format!("could not add a protected host: {}", error_chain(&e)))?;
        }
        info!("Kernel: {} protected host entries loaded", entries.len());
        Ok(())
    }

    /// Fill the second prefix trie the kernel program checks in addition to
    /// PROTECTED: a destination matching both is not counted. Always full
    /// length entries, since an exclusion names one address, most often the
    /// gateway's own, never a range.
    fn populate_excluded(ebpf: &mut Ebpf, exclude_ips: &[IpAddr]) -> Result<(), String> {
        if exclude_ips.is_empty() {
            return Ok(());
        }

        let mut trie: LpmTrie<&mut MapData, Addr, u8> = ebpf
            .map_mut("EXCLUDED")
            .ok_or("object has no 'EXCLUDED' map")?
            .try_into()
            .map_err(|e| format!("'EXCLUDED' is not an LPM trie: {}", error_chain(&e)))?;

        for ip in exclude_ips {
            // Always a full length match: an address stored in its mapped
            // 16 byte form, the same way VictimTargets::List's entries are.
            let key = aya::maps::lpm_trie::Key::new(128, to_addr(*ip));
            trie.insert(&key, &1u8, 0)
                .map_err(|e| format!("could not add an excluded host: {}", error_chain(&e)))?;
        }
        info!("Kernel: {} excluded host entries loaded", exclude_ips.len());
        Ok(())
    }

    /// Give the source sketch its row seeds, width and promotion bar. The seeds
    /// are random per run so an attacker cannot aim sources at one cell.
    fn populate_sketch(ebpf: &mut Ebpf, sizes: MapSizes) -> Result<(), String> {
        use std::hash::BuildHasher;
        let hasher = std::collections::hash_map::RandomState::new();
        let mut seeds: Array<&mut MapData, u64> = ebpf
            .map_mut("SKETCH_SEEDS")
            .ok_or("object has no 'SKETCH_SEEDS' map")?
            .try_into()
            .map_err(|e| format!("'SKETCH_SEEDS' has an unexpected type: {}", error_chain(&e)))?;
        for row in 0..ddos_stage1_common::SKETCH_ROWS as u32 {
            seeds
                .set(row, &hasher.hash_one(row), 0)
                .map_err(|e| format!("could not seed the sketch: {}", error_chain(&e)))?;
        }
        let mut conf: Array<&mut MapData, u32> = ebpf
            .map_mut("SKETCH_CONF")
            .ok_or("object has no 'SKETCH_CONF' map")?
            .try_into()
            .map_err(|e| format!("'SKETCH_CONF' has an unexpected type: {}", error_chain(&e)))?;
        for (i, v) in [sizes.sketch_width, sizes.sketch_promote, 1].into_iter().enumerate() {
            conf.set(i as u32, &v, 0)
                .map_err(|e| format!("could not configure the sketch: {}", error_chain(&e)))?;
        }
        Ok(())
    }

    /// Give the flow slot hash its random seed and the slot count. The seed is
    /// random per run so an attacker cannot aim flows at one slot.
    fn populate_flow_config(ebpf: &mut Ebpf, sizes: MapSizes) -> Result<(), String> {
        let mut conf: Array<&mut MapData, u64> = ebpf
            .map_mut("FLOW_CONF")
            .ok_or("object has no 'FLOW_CONF' map")?
            .try_into()
            .map_err(|e| format!("'FLOW_CONF' has an unexpected type: {}", error_chain(&e)))?;
        for (i, v) in [crate::flowstate::random_seed(), sizes.flow_slots as u64]
            .into_iter()
            .enumerate()
        {
            conf.set(i as u32, &v, 0)
                .map_err(|e| format!("could not configure the flow slots: {}", error_chain(&e)))?;
        }
        Ok(())
    }

    /// Read and clear every map, returning one sample per host that saw
    /// traffic.
    ///
    /// The maps are per CPU, so every read sums across CPUs. Without that a
    /// multi queue interface would report only whichever CPU happened to be
    /// read.
    ///
    /// Draining is read then delete rather than an atomic swap, so a packet
    /// arriving mid drain lands in the next window instead of this one. At
    /// window scale that is a rounding difference, and it is the same
    /// tradeoff the pcap backend already makes at its window boundary.
    pub fn drain(&mut self) -> Result<HashMap<IpAddr, WindowSample>, String> {
        let mut out: HashMap<IpAddr, WindowSample> = HashMap::new();

        let result = self
            .drain_counters(&mut out)
            .and_then(|_| self.drain_sources(&mut out))
            .and_then(|_| self.drain_source_tail(&mut out))
            .and_then(|_| self.drain_flows(&mut out))
            .and_then(|_| self.drain_ports(&mut out))
            .and_then(|_| self.drain_ttls(&mut out))
            .and_then(|_| self.drain_fingerprints(&mut out))
            .and_then(|_| self.drain_flow_slots(&mut out));

        self.stats.drains += 1;
        if result.is_err() {
            self.stats.errors += 1;
        }
        let (mut sources, mut flows, mut ports, mut ttls, mut fingerprints, mut flow_slots) =
            (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
        for sample in out.values() {
            self.stats.ingress_packets += sample.ingress_packets;
            self.stats.egress_packets += sample.egress_packets;
            sources += sample.sources.len() as u64;
            flows += sample.flows.len() as u64;
            ports += sample.ports.len() as u64;
            ttls += sample.ttls.len() as u64;
            fingerprints += sample.fingerprints.len() as u64;
            flow_slots += sample.flow_slots.len() as u64;
        }
        self.stats.source_entries = peak(self.stats.source_entries, sources);
        self.stats.flow_entries = peak(self.stats.flow_entries, flows);
        self.stats.port_entries = peak(self.stats.port_entries, ports);
        self.stats.ttl_entries = peak(self.stats.ttl_entries, ttls);
        self.stats.fingerprint_entries = peak(self.stats.fingerprint_entries, fingerprints);
        self.stats.flow_slot_entries = peak(self.stats.flow_slot_entries, flow_slots);

        result.map(|_| out)
    }

    /// Copy the per interface totals out of IFACE_IN and IFACE_OUT. The maps
    /// are cumulative and per CPU, so each read sums across CPUs.
    pub fn sync_interface_stats(&mut self) {
        if self.interface_stats.is_empty() {
            return;
        }
        if let Some(map) = self.ebpf.map("BLOCK_DROPS") {
            if let Ok(drops) = PerCpuArray::<&MapData, u64>::try_from(map) {
                if let Ok(per_cpu) = drops.get(&0, 0) {
                    crate::interface_readings::set_xdp_drops(per_cpu.iter().sum());
                }
            }
        }
        for (name, ingress_side) in [("IFACE_IN", true), ("IFACE_OUT", false)] {
            let map = match self.ebpf.map(name) {
                Some(m) => m,
                None => continue,
            };
            let map: PerCpuHashMap<&MapData, u32, u64> = match map.try_into() {
                Ok(m) => m,
                Err(_) => continue,
            };
            for (stats, index) in &self.interface_stats {
                let wanted = if ingress_side {
                    stats.direction == crate::capture::Direction::Ingress
                } else {
                    stats.direction == crate::capture::Direction::Egress
                };
                if !wanted {
                    continue;
                }
                if let Ok(per_cpu) = map.get(index, 0) {
                    stats.set_packets(per_cpu.iter().sum());
                }
            }
        }
    }

    fn drain_counters(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, Addr, Counters> = self
            .ebpf
            .map_mut("COUNTERS")
            .ok_or("object has no 'COUNTERS' map")?
            .try_into()
            .map_err(|e| format!("'COUNTERS' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<Addr> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let entry = out.entry(from_addr(&key)).or_default();
                for c in per_cpu.iter() {
                    entry.ingress_packets += c.ingress_packets;
                    entry.egress_packets += c.egress_packets;
                    entry.tcp += c.tcp;
                    entry.udp += c.udp;
                    entry.icmp += c.icmp;
                    entry.sctp += c.sctp;
                    entry.gre += c.gre;
                    entry.esp += c.esp;
                    entry.other += c.other;
                    entry.tcp_syn += c.tcp_syn;
                    entry.tcp_teardown += c.tcp_teardown;
                }
            }
            let _ = map.remove(&key);
        }
        Ok(())
    }

    fn drain_sources(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, SourceKey, u64> = self
            .ebpf
            .map_mut("SOURCES")
            .ok_or("object has no 'SOURCES' map")?
            .try_into()
            .map_err(|e| format!("'SOURCES' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<SourceKey> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                out.entry(from_addr(&key.victim))
                    .or_default()
                    .sources
                    .insert(from_addr(&key.source), total);
            }
            let _ = map.remove(&key);
        }

        // Sources the sketch promoted. They join the exact counts, so a heavy
        // source that arrived after the map filled still reaches dominance.
        let mut heavy: PerCpuHashMap<&mut MapData, SourceKey, u64> = self
            .ebpf
            .map_mut("HEAVY")
            .ok_or("object has no 'HEAVY' map")?
            .try_into()
            .map_err(|e| format!("'HEAVY' has an unexpected type: {}", error_chain(&e)))?;
        let keys: Vec<SourceKey> = heavy.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = heavy.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                *out.entry(from_addr(&key.victim))
                    .or_default()
                    .sources
                    .entry(from_addr(&key.source))
                    .or_insert(0) += total;
            }
            let _ = heavy.remove(&key);
        }
        Ok(())
    }

    /// Read the per host tail counts and estimate how many distinct sources
    /// made them, then start a new sketch epoch so the cells read as empty.
    fn drain_source_tail(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut tails: PerCpuHashMap<&mut MapData, Addr, u64> = self
            .ebpf
            .map_mut("TAIL_BY_VICTIM")
            .ok_or("object has no 'TAIL_BY_VICTIM' map")?
            .try_into()
            .map_err(|e| format!("'TAIL_BY_VICTIM' has an unexpected type: {}", error_chain(&e)))?;
        let keys: Vec<Addr> = tails.keys().filter_map(|k| k.ok()).collect();
        let mut per_host: Vec<(IpAddr, u64)> = Vec::new();
        for key in keys {
            if let Ok(per_cpu) = tails.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                if total > 0 {
                    per_host.push((from_addr(&key), total));
                }
            }
            let _ = tails.remove(&key);
        }
        if let Ok(mut global) = PerCpuArray::<&mut MapData, u64>::try_from(
            self.ebpf.map_mut("SOURCE_TAIL").ok_or("object has no 'SOURCE_TAIL' map")?,
        ) {
            let zeros = vec![0u64; num_cpus()];
            let _ = global.set(0, aya::maps::PerCpuValues::try_from(zeros).map_err(|e| e.to_string())?, 0);
        }

        let tail_total: u64 = per_host.iter().map(|(_, t)| *t).sum();
        if tail_total > 0 {
            let epoch = self.epoch;
            let width = self.sizes.sketch_width as usize;
            let sketch: PerCpuArray<&mut MapData, u64> = self
                .ebpf
                .map_mut("SKETCH")
                .ok_or("object has no 'SKETCH' map")?
                .try_into()
                .map_err(|e| format!("'SKETCH' has an unexpected type: {}", error_chain(&e)))?;
            let mut used = 0usize;
            for cell in 0..width {
                if let Ok(per_cpu) = sketch.get(&(cell as u32), 0) {
                    if per_cpu.iter().any(|v| (*v >> 32) as u32 == epoch && (*v as u32) > 0) {
                        used += 1;
                    }
                }
            }
            let distinct = linear_count(used, width);
            for (victim, tail) in per_host {
                // The sketch is shared, so each host gets the distinct count
                // in proportion to its share of the tail.
                let share = (distinct as f64 * tail as f64 / tail_total as f64).round() as usize;
                let sample = out.entry(victim).or_default();
                sample.source_tail_packets = tail;
                sample.source_tail_distinct = share.max(1).min(tail as usize);
            }
        }

        self.epoch = self.epoch.wrapping_add(1);
        let mut conf: Array<&mut MapData, u32> = self
            .ebpf
            .map_mut("SKETCH_CONF")
            .ok_or("object has no 'SKETCH_CONF' map")?
            .try_into()
            .map_err(|e| format!("'SKETCH_CONF' has an unexpected type: {}", error_chain(&e)))?;
        conf.set(2, &self.epoch, 0)
            .map_err(|e| format!("could not start a new sketch epoch: {}", error_chain(&e)))?;
        Ok(())
    }

    fn drain_ports(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, PortKey, u64> = self
            .ebpf
            .map_mut("PORT_HIST")
            .ok_or("object has no 'PORT_HIST' map")?
            .try_into()
            .map_err(|e| format!("'PORT_HIST' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<PortKey> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                out.entry(from_addr(&key.victim))
                    .or_default()
                    .ports
                    .insert(key.port, total);
            }
            let _ = map.remove(&key);
        }
        Ok(())
    }

    fn drain_ttls(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, TtlKey, u64> = self
            .ebpf
            .map_mut("TTL_HIST")
            .ok_or("object has no 'TTL_HIST' map")?
            .try_into()
            .map_err(|e| format!("'TTL_HIST' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<TtlKey> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                out.entry(from_addr(&key.victim))
                    .or_default()
                    .ttls
                    .insert(key.ttl, total);
            }
            let _ = map.remove(&key);
        }
        Ok(())
    }

    fn drain_fingerprints(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, FingerprintKey, u64> = self
            .ebpf
            .map_mut("FINGERPRINT_HIST")
            .ok_or("object has no 'FINGERPRINT_HIST' map")?
            .try_into()
            .map_err(|e| format!("'FINGERPRINT_HIST' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<FingerprintKey> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                out.entry(from_addr(&key.victim))
                    .or_default()
                    .fingerprints
                    .insert(key.bucket, total);
            }
            let _ = map.remove(&key);
        }
        Ok(())
    }

    fn drain_flow_slots(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, FlowSlotKey, u64> = self
            .ebpf
            .map_mut("FLOW_HIST")
            .ok_or("object has no 'FLOW_HIST' map")?
            .try_into()
            .map_err(|e| format!("'FLOW_HIST' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<FlowSlotKey> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let total: u64 = per_cpu.iter().sum();
                out.entry(from_addr(&key.victim))
                    .or_default()
                    .flow_slots
                    .insert(key.slot, total);
            }
            let _ = map.remove(&key);
        }
        Ok(())
    }

    fn drain_flows(&mut self, out: &mut HashMap<IpAddr, WindowSample>) -> Result<(), String> {
        let mut map: PerCpuHashMap<&mut MapData, FlowKey, u64> = self
            .ebpf
            .map_mut("FLOWS")
            .ok_or("object has no 'FLOWS' map")?
            .try_into()
            .map_err(|e| format!("'FLOWS' has an unexpected type: {}", error_chain(&e)))?;

        let keys: Vec<FlowKey> = map.keys().filter_map(|k| k.ok()).collect();
        for key in keys {
            if let Ok(per_cpu) = map.get(&key, 0) {
                let victim = from_addr(&key.victim);
                out.entry(victim).or_default().flows.insert(
                    (from_addr(&key.source), victim, key.dst_port, key.proto),
                    per_cpu.iter().sum(),
                );
            }
            let _ = map.remove(&key);
        }
        Ok(())
    }
}

impl Drop for KernelCapture {
    fn drop(&mut self) {
        // The programs detach when `ebpf` drops. The qdisc does not, so a
        // restart would otherwise accumulate one per run.
        for iface in &self.egress_interfaces {
            if let Ok(iface_c) = iface_cstring(iface) {
                let _ = tc::qdisc_detach_program(iface_c.as_c_str(), TcAttachType::Egress.into(), "egress");
            }
        }
    }
}

/// An interface name as the C string aya takes.
fn iface_cstring(name: &str) -> Result<std::ffi::CString, String> {
    std::ffi::CString::new(name).map_err(|_| format!("interface name '{name}' contains a NUL byte"))
}

/// Flatten an error and everything that caused it into one line.
///
/// aya wraps the real reason several layers down, so the outermost message is
/// usually just "error loading <path>". Verifier rejections in particular
/// carry their log in an inner error, and without this they are invisible.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(inner) = source {
        out.push_str(&format!(": {inner}"));
        source = inner.source();
    }
    out
}

/// Convert to the 16 byte form the maps use. IPv4 is stored mapped, so one key
/// type covers both families.
fn to_addr(ip: IpAddr) -> Addr {
    match ip {
        IpAddr::V4(v4) => ddos_stage1_common::v4_mapped(v4.octets()),
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Recover an address, unwrapping the mapped form back to IPv4 so logs and the
/// dashboard show what an operator configured rather than a mapped form.
fn from_addr(addr: &Addr) -> IpAddr {
    let is_v4_mapped = addr[..10].iter().all(|b| *b == 0) && addr[10] == 0xff && addr[11] == 0xff;
    if is_v4_mapped {
        IpAddr::from([addr[12], addr[13], addr[14], addr[15]])
    } else {
        IpAddr::from(*addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_survives_a_round_trip_through_the_mapped_form() {
        let ip: IpAddr = "192.0.2.3".parse().unwrap();
        assert_eq!(from_addr(&to_addr(ip)), ip);
    }

    #[test]
    fn v6_survives_a_round_trip() {
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(from_addr(&to_addr(ip)), ip);
    }

    #[test]
    fn a_v6_address_is_not_mistaken_for_a_mapped_v4() {
        // Only the exact mapped prefix should unwrap, so an address that
        // merely ends in the same bytes stays IPv6.
        let ip: IpAddr = "2001:db8::ffff:c000:203".parse().unwrap();
        assert!(matches!(from_addr(&to_addr(ip)), IpAddr::V6(_)));
    }

    #[test]
    fn the_v4_mapped_prefix_is_recognised() {
        let addr = ddos_stage1_common::v4_mapped([10, 0, 0, 1]);
        assert_eq!(from_addr(&addr), "10.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn the_unspecified_v6_address_is_not_treated_as_v4() {
        assert!(matches!(from_addr(&[0u8; 16]), IpAddr::V6(_)));
    }
}
