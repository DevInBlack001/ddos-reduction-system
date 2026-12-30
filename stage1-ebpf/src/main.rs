//! The in kernel half of Stage 1.
//!
//! Two programs share one object file and one set of maps:
//!
//!   `ingress` runs on XDP, in the driver path before the kernel builds an
//!   skb. It counts packets, protocols, sources, and flows for traffic headed
//!   to a protected host.
//!
//!   `egress` runs on TC, because XDP cannot observe the egress path at all.
//!   It only increments a counter, which is what the drop measurement needs.
//!
//! Nothing is decided here. There is no floating point and no `log2` in BPF,
//! so entropy, the rate, and every boundary stay in user space. This side only
//! accumulates; user space drains the maps when a window closes.
//!
//! Both programs return pass unconditionally. Dropping happens later, once the
//! telemetry path is proven against the existing one.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{__sk_buff, xdp_action, TC_ACT_PIPE},
    helpers::bpf_ktime_get_ns,
    macros::{classifier, map, xdp},
    maps::{Array, HashMap, LpmTrie, PerCpuArray, PerCpuHashMap},
    programs::{TcContext, XdpContext},
    EbpfContext,
};
use core::mem;
use ddos_stage1_common::{
    ipv4_carries_transport, ipv4_header_len, sketch_cell, SKETCH_ROWS, ipv6_ext_len, ipv6_fragment_carries_transport,
    flow_slot, tcp_state, v4_mapped, Addr, Counters, FingerprintKey, FlowKey, FlowSlotKey, PortKey,
    SourceKey, TtlKey, PROTO_AH, TCP_ACK, TCP_FIN, TCP_RST, TCP_STATE_SYN, TCP_STATE_TEARDOWN, TCP_SYN,
    PROTO_DSTOPTS, PROTO_ESP, PROTO_FRAGMENT, PROTO_GRE, PROTO_HOPOPTS, PROTO_ICMP,
    PROTO_ICMPV6, PROTO_ROUTING, PROTO_SCTP, PROTO_TCP, PROTO_UDP,
};
use network_types::{
    eth::EthHdr,
    ip::{Ipv4Hdr, Ipv6Hdr},
    tcp::TcpHdr,
    udp::UdpHdr,
};

/// Ethertypes, read as raw bytes rather than through an enum.
///
/// Loading arbitrary wire bytes into an enum with a fixed set of variants is
/// undefined behaviour the moment traffic carries anything else, and VLAN
/// tagged frames do exactly that.
const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86DD;
const ETH_P_8021Q: u16 = 0x8100;
const ETH_P_8021AD: u16 = 0x88A8;

/// How many IPv6 extension headers to walk before giving up on finding the
/// transport header. Bounded for the verifier; a packet nested deeper is
/// counted with no ports.
const MAX_IPV6_EXT_DEPTH: usize = 2;

/// Upper bound on the transport header offset. Clamping it to a range lets the
/// verifier merge the many exact offsets it would otherwise explore one by one.
const L4_OFFSET_MASK: usize = 0x1FFF;

/// Bytes a VLAN tag adds: the ethertype that introduced it plus the tag.
const VLAN_HDR_LEN: usize = 4;

/// How many stacked VLAN tags to walk. Two covers 802.1Q and QinQ, and a fixed
/// bound is what lets the verifier accept this at all.
const MAX_VLAN_DEPTH: usize = 2;

/// V7: TCP option kind numbers this program weighs for the fingerprint
/// bucket. Matches `stage1/src/capture.rs`'s pcap side exactly, so both
/// backends mean the same thing by the same bucket number.
const TCP_OPT_EOL: u8 = 0;
const TCP_OPT_NOP: u8 = 1;
const TCP_OPT_MSS: u8 = 2;
const TCP_OPT_WSCALE: u8 = 3;
const TCP_OPT_SACK_PERM: u8 = 4;
const TCP_OPT_SACK: u8 = 5;
const TCP_OPT_TIMESTAMP: u8 = 8;

const OPT_MSS: u8 = 1 << 0;
const OPT_WSCALE: u8 = 1 << 1;
const OPT_SACK: u8 = 1 << 2;
const OPT_TIMESTAMP: u8 = 1 << 3;

/// How many TCP option entries to walk. A SYN's data offset caps total
/// option bytes at 40 (max data offset 15 x 4 minus the 20 byte fixed
/// header), and every common OS stack's SYN carries at most 5 to 7 options,
/// so this covers every real signature with headroom, the same
/// "as deep as this needs to go" reasoning `MAX_VLAN_DEPTH` above already
/// uses. Only the iteration count needs to be compile time bounded for the
/// verifier; each read still goes through `ptr_at`'s checked access.
const MAX_TCP_OPTION_STEPS: usize = 10;

// The sizes below are compiled in defaults, not fixed limits. User space
// overrides each one at load time from a CLI flag (see kernel.rs), so a
// deployment with more hosts, more sources, or more memory does not need a
// rebuilt object. The values here are what a modest gateway needs.

/// Protected hosts, as a prefix trie so a single lookup serves both an
/// explicit address list and a subnet. An address list is stored as full
/// length prefixes.
///
/// Sized by `--max-protected-hosts`.
#[map]
static PROTECTED: LpmTrie<Addr, u8> = LpmTrie::with_max_entries(1024, 0);

/// Addresses carved out of PROTECTED, most often the gateway's own address
/// falling inside a --victim-subnet range. Checked in addition to PROTECTED,
/// never instead of it: a destination must match PROTECTED and not match
/// this trie to be treated as protected. Empty, and therefore free, when no
/// exclusion is configured.
///
/// Sized by `--max-protected-hosts`, the same knob PROTECTED uses: an
/// exclusion list is always a small subset of the hosts it carves an
/// address out of, so it does not need a flag of its own.
#[map]
static EXCLUDED: LpmTrie<Addr, u8> = LpmTrie::with_max_entries(1024, 0);

/// Per host counters for the current window.
/// Per CPU so concurrent receive queues cannot lose an increment. Each CPU
/// updates only its own slot, and user space sums them when draining.
///
/// Sized by `--max-protected-hosts`. This is the map that binds first when
/// protecting many hosts, since the trie above stores a subnet as one entry.
#[map]
static COUNTERS: PerCpuHashMap<Addr, Counters> = PerCpuHashMap::with_max_entries(256, 0);

/// Per host, per source packet counts. User space computes entropy from this.
///
/// Bounded because the key is attacker controlled: a randomized source flood
/// would otherwise try to allocate an entry per packet. Raising the bound
/// buys accuracy under a wider flood, it does not remove the exposure.
///
/// Sized by `--max-sources`.
#[map]
static SOURCES: PerCpuHashMap<SourceKey, u64> = PerCpuHashMap::with_max_entries(65_536, 0);

/// V13: Count-Min Sketch for sources that found `SOURCES` full. Four rows of
/// `width` cells. A cell packs the window epoch in its high 32 bits and the
/// packet count in the low 32, so a stale cell reads as zero and user space
/// never has to clear the array. User space sets the real size at load.
#[map]
static SKETCH: PerCpuArray<u64> = PerCpuArray::with_max_entries(4 * 8192, 0);

/// V13: one random seed per sketch row, written by user space at load.
#[map]
static SKETCH_SEEDS: Array<u64> = Array::with_max_entries(4, 0);

/// V13: [0] row width, [1] packets that promote a source to `HEAVY`,
/// [2] current epoch.
#[map]
static SKETCH_CONF: Array<u32> = Array::with_max_entries(3, 0);

/// V13: sources the sketch says carry real volume, counted exactly from the
/// moment of promotion with the sketch estimate as their starting count. Small
/// and separate from `SOURCES`, so a flood of one packet sources cannot fill
/// it: none of them reaches the promotion bar.
#[map]
static HEAVY: PerCpuHashMap<SourceKey, u64> = PerCpuHashMap::with_max_entries(1024, 0);

/// V13: packets that went to the sketch and were not promoted, this window,
/// across all hosts. Sets the collision noise a promotion has to clear.
#[map]
static SOURCE_TAIL: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// V13: the same tail count per protected host, which user space needs to
/// attribute the tail to the right host. Sized by `--max-protected-hosts`.
#[map]
static TAIL_BY_VICTIM: PerCpuHashMap<Addr, u64> = PerCpuHashMap::with_max_entries(256, 0);

/// Flow table behind the dashboard's network map.
///
/// Fills before SOURCES does, because a source with several destination ports
/// occupies one entry per port here and one entry in total there.
///
/// Sized by `--max-flows`.
#[map]
static FLOWS: PerCpuHashMap<FlowKey, u64> = PerCpuHashMap::with_max_entries(8192, 0);

/// V7: per host, per source port packet counts. User space computes source
/// port entropy from this, invariant under source address forgery unlike
/// `SOURCES` above.
///
/// Port space is 16 bit per host, so one host cannot use more than 65,536
/// entries. The map is shared by every protected host, though, so a flood that
/// randomizes source ports toward one host can fill entries the others need.
/// User space sets the real size at load (`--max-port-entries`).
#[map]
static PORT_HIST: PerCpuHashMap<PortKey, u64> = PerCpuHashMap::with_max_entries(65_536, 0);

/// V7: per host, per TTL / hop limit packet counts. User space computes TTL
/// variance from this. TTL is 8 bit, so one host uses at most 256 entries; user
/// space sizes the map at 256 per protected host when it loads.
#[map]
static TTL_HIST: PerCpuHashMap<TtlKey, u64> = PerCpuHashMap::with_max_entries(256, 0);

/// V7: per host, per TCP fingerprint bucket SYN counts. User space computes
/// fingerprint diversity from this. The bucket is a small fixed table index
/// (option ordering plus a window size range, p0f style), not a hash of
/// arbitrary bytes, so one host uses at most 64 entries; user space sizes the
/// map at 64 per protected host when it loads.
#[map]
static FINGERPRINT_HIST: PerCpuHashMap<FingerprintKey, u64> = PerCpuHashMap::with_max_entries(64, 0);

/// V16: per host, per flow slot packet counts. User space marks each present
/// slot active and derives flow count, density, persistence and age from them.
/// A slot is a hash of the flow modulo `FLOW_CONF[1]`, so one host uses at
/// most `--flow-slots` entries (65,536 at the most). The map is shared by every
/// protected host; user space sets the real size at load (`--max-flow-entries`).
#[map]
static FLOW_HIST: PerCpuHashMap<FlowSlotKey, u64> = PerCpuHashMap::with_max_entries(262_144, 0);

/// V16: [0] random seed for the slot hash, [1] slots per host. Written by user
/// space at load.
#[map]
static FLOW_CONF: Array<u64> = Array::with_max_entries(2, 0);

/// A single zeroed `Counters`, used only to seed a new entry.
///
/// The kernel zero initialises array maps, and nothing here ever writes to
/// this one, so reading index 0 always yields zeros. That is the way to get a
/// zeroed struct without a stack allocation, which would compile to a memset.
#[map]
static ZEROED: PerCpuArray<Counters> = PerCpuArray::with_max_entries(1, 0);

/// IPv4 sources Stage 2 has blocked, keyed by the four address bytes in wire
/// order. The value is the expiry in CLOCK_MONOTONIC nanoseconds: an entry
/// drops traffic until then and is ignored afterwards. User space pins this
/// map under bpffs and is the only writer.
#[map]
static BLOCK_V4: HashMap<[u8; 4], u64> = HashMap::with_max_entries(65_536, 0);

/// Packets dropped because their source was in `BLOCK_V4`.
#[map]
static BLOCK_DROPS: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Packets for protected hosts seen per interface, keyed by interface index,
/// one map per side. The key space is the host's own interfaces, so no sender
/// can grow either map past the cap. User space reads these for the per interface
/// readings and never zeroes them, so the counts are cumulative.
#[map]
static IFACE_IN: PerCpuHashMap<u32, u64> = PerCpuHashMap::with_max_entries(32, 0);

#[map]
static IFACE_OUT: PerCpuHashMap<u32, u64> = PerCpuHashMap::with_max_entries(32, 0);

#[xdp]
pub fn ingress(ctx: XdpContext) -> u32 {
    // A packet that could not be parsed, or is not headed to a protected
    // host, is simply not counted and passes. A counted packet is dropped
    // when its source is blocked: counting comes first so detection still
    // sees the traffic it has asked to have dropped.
    match observe_ingress(&ctx) {
        Some(source) if is_blocked(&source) => {
            if let Some(count) = BLOCK_DROPS.get_ptr_mut(0) {
                unsafe { *count += 1 };
            }
            xdp_action::XDP_DROP
        }
        _ => xdp_action::XDP_PASS,
    }
}

/// True when `source` is an IPv4 address with a live entry in `BLOCK_V4`.
#[inline(always)]
fn is_blocked(source: &Addr) -> bool {
    // IPv4 is stored in its mapped form: ten zero bytes, then 0xffff.
    let mut zero = 0u8;
    for i in 0..10 {
        zero |= source[i];
    }
    if zero != 0 || source[10] != 0xff || source[11] != 0xff {
        return false;
    }
    let key = [source[12], source[13], source[14], source[15]];
    match unsafe { BLOCK_V4.get(&key) } {
        Some(expiry) => *expiry > unsafe { bpf_ktime_get_ns() },
        None => false,
    }
}

#[classifier]
pub fn egress(ctx: TcContext) -> i32 {
    let _ = observe_egress(&ctx);
    TC_ACT_PIPE
}

/// Read `T` at `offset`, refusing to read past the end of the packet.
///
/// The verifier rejects any load it cannot prove is in bounds, so this check
/// is what makes the program loadable at all, not a defensive extra.
#[inline(always)]
unsafe fn ptr_at<T>(start: usize, end: usize, offset: usize) -> Option<*const T> {
    if start + offset + mem::size_of::<T>() > end {
        return None;
    }
    Some((start + offset) as *const T)
}

/// The addresses and protocol of one packet, once the headers are parsed.
struct Parsed {
    source: Addr,
    dest: Addr,
    /// The IP protocol number, kept as a raw byte: a wire value outside an enum's
    /// variants is undefined behaviour to load into it.
    proto: u8,
    /// Offset of the transport header, if the packet has one to read.
    l4_offset: usize,
    /// False for a fragment, or when the extension headers could not be walked
    /// to a transport header. Ports and fingerprints read as absent then.
    has_l4: bool,
    /// V7: IPv4 TTL or IPv6 hop limit.
    ttl: u8,
}

/// Parse Ethernet, any VLAN tags, and IP.
///
/// Returns `None` for anything that is not IPv4 or IPv6, and for anything too
/// short to read. VLAN tagged frames are followed rather than skipped: the
/// pcap backend's filter has always accepted them, so ignoring them here would
/// make the two backends disagree on the same traffic.
#[inline(always)]
unsafe fn parse(start: usize, end: usize) -> Option<Parsed> {
    // The ethertype sits after the two MAC addresses. Read as raw bytes,
    // because a frame can carry any value here and only some are known.
    let mut offset = EthHdr::LEN - mem::size_of::<u16>();
    let mut ether_type = u16::from_be(*(ptr_at::<u16>(start, end, offset)?));
    offset += mem::size_of::<u16>();

    // Walk stacked tags. Bounded rather than looping until a non VLAN type,
    // both because QinQ is as deep as this needs to go and because the
    // verifier rejects a loop it cannot bound.
    for _ in 0..MAX_VLAN_DEPTH {
        if ether_type != ETH_P_8021Q && ether_type != ETH_P_8021AD {
            break;
        }
        // The tag is two bytes of control data followed by the real ethertype.
        ether_type = u16::from_be(*(ptr_at::<u16>(start, end, offset + 2)?));
        offset += VLAN_HDR_LEN;
    }

    match ether_type {
        ETH_P_IPV4 => {
            let ip: *const Ipv4Hdr = ptr_at(start, end, offset)?;
            // A header length below the minimum is malformed, as the pcap
            // backend's parser also treats it.
            let header_len = ipv4_header_len((*ip).vihl & 0x0F)?;
            // Protocol number is the byte at offset 9 of the header.
            let proto = *(ptr_at::<u8>(start, end, offset + 9)?);
            Some(Parsed {
                source: v4_mapped((*ip).src_addr),
                dest: v4_mapped((*ip).dst_addr),
                proto,
                l4_offset: (offset + header_len) & L4_OFFSET_MASK,
                has_l4: ipv4_carries_transport(u16::from_be_bytes((*ip).frags)),
                ttl: (*ip).ttl,
            })
        }
        ETH_P_IPV6 => {
            let ip: *const Ipv6Hdr = ptr_at(start, end, offset)?;
            // Next header is the byte at offset 6 of the fixed header.
            let mut proto = *(ptr_at::<u8>(start, end, offset + 6)?);
            let mut l4_offset = offset + Ipv6Hdr::LEN;
            let mut has_l4 = true;
            // Walk the extension headers to the transport header. A fragment
            // header, a truncated header, or nesting beyond the bound leaves
            // no transport header to read.
            for _ in 0..MAX_IPV6_EXT_DEPTH {
                if proto == PROTO_FRAGMENT {
                    let Some(h) = ptr_at::<[u8; 4]>(start, end, l4_offset) else {
                        has_l4 = false;
                        break;
                    };
                    if !ipv6_fragment_carries_transport(u16::from_be_bytes([(*h)[2], (*h)[3]])) {
                        has_l4 = false;
                    }
                    proto = (*h)[0];
                    l4_offset += 8;
                    continue;
                }
                if !matches!(proto, PROTO_HOPOPTS | PROTO_ROUTING | PROTO_DSTOPTS | PROTO_AH) {
                    break;
                }
                let Some(h) = ptr_at::<[u8; 2]>(start, end, l4_offset) else {
                    has_l4 = false;
                    break;
                };
                let Some(len) = ipv6_ext_len(proto, (*h)[1]) else { break };
                proto = (*h)[0];
                l4_offset += len;
            }
            if matches!(proto, PROTO_FRAGMENT | PROTO_HOPOPTS | PROTO_ROUTING | PROTO_DSTOPTS | PROTO_AH) {
                has_l4 = false;
            }
            Some(Parsed {
                source: (*ip).src_addr,
                dest: (*ip).dst_addr,
                proto,
                l4_offset: l4_offset & L4_OFFSET_MASK,
                has_l4,
                ttl: (*ip).hop_limit,
            })
        }
        _ => None,
    }
}

/// Destination port, or 0 for protocols that have none.
#[inline(always)]
unsafe fn dest_port(start: usize, end: usize, p: &Parsed) -> u16 {
    if !p.has_l4 {
        return 0;
    }
    match p.proto {
        PROTO_TCP => match ptr_at::<TcpHdr>(start, end, p.l4_offset) {
            Some(h) => u16::from_be_bytes((*h).dest),
            None => 0,
        },
        PROTO_UDP => match ptr_at::<UdpHdr>(start, end, p.l4_offset) {
            Some(h) => u16::from_be_bytes((*h).dst),
            None => 0,
        },
        _ => 0,
    }
}

/// V7: source port, or 0 for protocols that have none. Mirrors `dest_port`
/// exactly, reading `.source` instead of `.dest` on the same already parsed
/// header.
#[inline(always)]
unsafe fn source_port(start: usize, end: usize, p: &Parsed) -> u16 {
    if !p.has_l4 {
        return 0;
    }
    match p.proto {
        PROTO_TCP => match ptr_at::<TcpHdr>(start, end, p.l4_offset) {
            Some(h) => u16::from_be_bytes((*h).source),
            None => 0,
        },
        PROTO_UDP => match ptr_at::<UdpHdr>(start, end, p.l4_offset) {
            Some(h) => u16::from_be_bytes((*h).src),
            None => 0,
        },
        _ => 0,
    }
}

/// V7: reduce a TCP SYN's options and window size to one of
/// `FINGERPRINT_HIST`'s 64 buckets. `None` for anything that is not a TCP
/// SYN, or too short to hold a full TCP header: fingerprinting is a SYN
/// only technique, and forcing every other packet into some bucket would
/// mix "not applicable" with a real, if unusual, all zero fingerprint.
///
/// Matches `stage1/src/capture.rs`'s `fingerprint_bucket` exactly: 4 bits of
/// option presence (MSS, window scale, SACK permitted or SACK, timestamp;
/// NOP is padding, not counted), 2 bits of window size range.
#[inline(always)]
unsafe fn fingerprint_bucket(start: usize, end: usize, p: &Parsed) -> Option<u8> {
    if !p.has_l4 || p.proto != PROTO_TCP {
        return None;
    }
    let tcp: *const TcpHdr = ptr_at(start, end, p.l4_offset)?;
    if (*tcp).syn() == 0 {
        return None;
    }

    let opts_start = p.l4_offset + TcpHdr::LEN;
    // Positions inside the options are kept relative and small, so the
    // verifier sees a few values per step and can merge repeated states even
    // when the header offset itself varies.
    let opts_len = ((*tcp).doff() as usize * 4).saturating_sub(TcpHdr::LEN) & 0x3F;

    let mut presence: u8 = 0;
    let mut pos = 0usize;
    for _ in 0..MAX_TCP_OPTION_STEPS {
        if pos >= opts_len {
            break;
        }
        let kind = match ptr_at::<u8>(start, end, opts_start + pos) {
            Some(k) => *k,
            None => break,
        };
        match kind {
            TCP_OPT_EOL => break,
            TCP_OPT_NOP => pos += 1,
            TCP_OPT_MSS => {
                presence |= OPT_MSS;
                pos += 4;
            }
            TCP_OPT_WSCALE => {
                presence |= OPT_WSCALE;
                pos += 3;
            }
            TCP_OPT_SACK_PERM => {
                presence |= OPT_SACK;
                pos += 2;
            }
            TCP_OPT_TIMESTAMP => {
                presence |= OPT_TIMESTAMP;
                pos += 10;
            }
            _ => {
                // TCP_OPT_SACK or anything unrecognised: kind then a length
                // byte then data, the general TCP option shape. Reading the
                // length is what lets the walk skip it correctly rather
                // than desyncing on whatever comes after.
                let len = match ptr_at::<u8>(start, end, opts_start + pos + 1) {
                    Some(l) => *l as usize,
                    None => break,
                };
                if kind == TCP_OPT_SACK {
                    presence |= OPT_SACK;
                }
                pos += len.max(2);
            }
        }
        pos &= 0x7F;
    }

    let window = u16::from_be_bytes((*tcp).window);
    let window_bucket: u8 = match window {
        0 => 0,
        1..=8192 => 1,
        8193..=32768 => 2,
        _ => 3,
    };

    Some(presence | (window_bucket << 4))
}

/// V16: the TCP connection state of a packet, as `TCP_STATE_*` from the common
/// crate. 0 for anything that is not TCP, has no readable header, or carries
/// neither a connection attempt nor a teardown.
#[inline(always)]
unsafe fn tcp_flags_state(start: usize, end: usize, p: &Parsed) -> u8 {
    if !p.has_l4 || p.proto != PROTO_TCP {
        return 0;
    }
    let Some(tcp) = ptr_at::<TcpHdr>(start, end, p.l4_offset) else { return 0 };
    let mut flags = 0u8;
    if (*tcp).fin() != 0 {
        flags |= TCP_FIN;
    }
    if (*tcp).syn() != 0 {
        flags |= TCP_SYN;
    }
    if (*tcp).rst() != 0 {
        flags |= TCP_RST;
    }
    if (*tcp).ack() != 0 {
        flags |= TCP_ACK;
    }
    tcp_state(flags)
}

/// Whether this address is one of the hosts being protected.
///
/// Excluded addresses are checked here rather than left out of PROTECTED at
/// load time, because PROTECTED's subnet entry is one trie node covering the
/// whole range; there is no way to carve a single host back out of a prefix
/// match without a second, separate check.
#[inline(always)]
fn is_protected(addr: &Addr) -> bool {
    let key = aya_ebpf::maps::lpm_trie::Key::new(128, *addr);
    PROTECTED.get(&key).is_some() && EXCLUDED.get(&key).is_none()
}

#[inline(always)]
fn bump_counters(victim: &Addr, proto: u8, ingress_side: bool, state: u8) {
    // Seed the entry on first sight. The zeroed value comes from a map the
    // kernel zero initialises, because building one on the stack compiles to
    // a memset and BPF has no implementation of it.
    if unsafe { COUNTERS.get(victim) }.is_none() {
        let Some(zero) = ZEROED.get(0) else { return };
        if COUNTERS.insert(victim, zero, 0).is_err() {
            return;
        }
    }

    // Updated through a pointer rather than read, copied, and written back.
    // Copying would put the whole struct on the stack for no benefit.
    let Some(c) = COUNTERS.get_ptr_mut(victim) else { return };
    let c = unsafe { &mut *c };

    if ingress_side {
        c.ingress_packets += 1;
        if state == TCP_STATE_SYN {
            c.tcp_syn += 1;
        } else if state == TCP_STATE_TEARDOWN {
            c.tcp_teardown += 1;
        }
        match proto {
            PROTO_TCP => c.tcp += 1,
            PROTO_UDP => c.udp += 1,
            PROTO_ICMP | PROTO_ICMPV6 => c.icmp += 1,
            PROTO_SCTP => c.sctp += 1,
            PROTO_GRE => c.gre += 1,
            PROTO_ESP => c.esp += 1,
            _ => c.other += 1,
        }
    } else {
        c.egress_packets += 1;
    }
}

/// Count a source: exact while `SOURCES` has room, then through the sketch.
#[inline(always)]
fn bump_source(key: &SourceKey) {
    if let Some(n) = SOURCES.get_ptr_mut(key) {
        unsafe { *n += 1 };
        return;
    }
    if let Some(n) = HEAVY.get_ptr_mut(key) {
        unsafe { *n += 1 };
        return;
    }
    if SOURCES.insert(key, &1u64, 0).is_ok() {
        return;
    }
    sketch_add(key);
}

/// Kept out of line: inlined into `ingress` it pushed the program past the
/// 512 byte BPF stack limit.
#[inline(never)]
fn sketch_add(key: &SourceKey) {
    let (Some(width), Some(promote), Some(epoch)) =
        (SKETCH_CONF.get(0), SKETCH_CONF.get(1), SKETCH_CONF.get(2))
    else {
        return;
    };
    let (width, promote, epoch) = (*width, *promote, *epoch);
    if width == 0 {
        return;
    }
    let Some(tail) = SOURCE_TAIL.get_ptr_mut(0) else { return };

    let mut estimate = u32::MAX;
    let mut row = 0;
    while row < SKETCH_ROWS {
        let Some(seed) = SKETCH_SEEDS.get(row as u32) else { return };
        let cell = row as u32 * width + sketch_cell(key, *seed, width);
        if let Some(slot) = SKETCH.get_ptr_mut(cell) {
            let v = unsafe { *slot };
            let count = if (v >> 32) as u32 == epoch { v as u32 } else { 0 };
            let next = count.saturating_add(1);
            unsafe { *slot = ((epoch as u64) << 32) | next as u64 };
            if next < estimate {
                estimate = next;
            }
        }
        row += 1;
    }

    // Collisions lift every estimate by about the tail's average cell load.
    let noise = (unsafe { *tail } / width as u64) * 3;
    if estimate >= promote && estimate as u64 > noise {
        if HEAVY.insert(key, &(estimate as u64), 0).is_ok() {
            let earlier = (estimate - 1) as u64;
            unsafe { *tail = (*tail).saturating_sub(earlier) };
            victim_tail(&key.victim, 0, earlier);
            return;
        }
    }
    unsafe { *tail += 1 };
    victim_tail(&key.victim, 1, 0);
}

#[inline(never)]
fn victim_tail(victim: &Addr, add: u64, sub: u64) {
    if let Some(t) = TAIL_BY_VICTIM.get_ptr_mut(victim) {
        unsafe { *t = (*t).saturating_sub(sub) + add };
        return;
    }
    let _ = TAIL_BY_VICTIM.insert(victim, &add.saturating_sub(sub), 0);
}

#[inline(always)]
fn bump_flow(key: &FlowKey) {
    let next = match unsafe { FLOWS.get(key) } {
        Some(n) => *n + 1,
        None => 1,
    };
    let _ = FLOWS.insert(key, &next, 0);
}

/// V7: same shape as `bump`/`bump_flow`, kept as three separate, fully
/// concrete functions rather than one generalised over the key type, so a
/// mistake in the new maps' wiring cannot touch the already proven ingress
/// path for `SOURCES`/`FLOWS`.
#[inline(always)]
fn bump_port(key: &PortKey) {
    let next = match unsafe { PORT_HIST.get(key) } {
        Some(n) => *n + 1,
        None => 1,
    };
    let _ = PORT_HIST.insert(key, &next, 0);
}

#[inline(always)]
fn bump_ttl(key: &TtlKey) {
    let next = match unsafe { TTL_HIST.get(key) } {
        Some(n) => *n + 1,
        None => 1,
    };
    let _ = TTL_HIST.insert(key, &next, 0);
}

#[inline(always)]
fn bump_fingerprint(key: &FingerprintKey) {
    let next = match unsafe { FINGERPRINT_HIST.get(key) } {
        Some(n) => *n + 1,
        None => 1,
    };
    let _ = FINGERPRINT_HIST.insert(key, &next, 0);
}

/// V16: count a packet against its flow slot. Reads the seed and slot count
/// user space wrote; without them (map unset) the packet is not counted.
#[inline(always)]
fn bump_flow_slot(victim: &Addr, source: &Addr, source_port: u16, dest_port: u16, proto: u8) {
    let (Some(seed), Some(slots)) = (FLOW_CONF.get(0), FLOW_CONF.get(1)) else { return };
    if *slots == 0 {
        return;
    }
    let key = FlowSlotKey {
        victim: *victim,
        slot: flow_slot(victim, source, source_port, dest_port, proto, *seed, *slots as u32),
    };
    let next = match unsafe { FLOW_HIST.get(&key) } {
        Some(n) => *n + 1,
        None => 1,
    };
    let _ = FLOW_HIST.insert(&key, &next, 0);
}

#[inline(always)]
fn bump_iface(map: &PerCpuHashMap<u32, u64>, ifindex: u32) {
    let next = match unsafe { map.get(&ifindex) } {
        Some(n) => *n + 1,
        None => 1,
    };
    let _ = map.insert(&ifindex, &next, 0);
}

fn observe_ingress(ctx: &XdpContext) -> Option<Addr> {
    let start = ctx.data();
    let end = ctx.data_end();

    let parsed = unsafe { parse(start, end) }?;
    if !is_protected(&parsed.dest) {
        return None;
    }

    bump_iface(&IFACE_IN, ctx.ingress_ifindex() as u32);

    let tcp_conn_state = unsafe { tcp_flags_state(start, end, &parsed) };
    bump_counters(&parsed.dest, parsed.proto, true, tcp_conn_state);
    bump_source(
        &SourceKey {
            victim: parsed.dest,
            source: parsed.source,
        },
    );
    bump_flow(&FlowKey {
        source: parsed.source,
        victim: parsed.dest,
        dst_port: unsafe { dest_port(start, end, &parsed) },
        proto: parsed.proto,
        _pad: 0,
    });

    let sport = unsafe { source_port(start, end, &parsed) };
    bump_flow_slot(
        &parsed.dest,
        &parsed.source,
        sport,
        unsafe { dest_port(start, end, &parsed) },
        parsed.proto,
    );

    // V7: port entropy and TTL variance are computed on every ingress
    // packet, matching the pcap backend, where a protocol with no port
    // reads as 0. Fingerprint diversity is SYN only.
    bump_port(&PortKey {
        victim: parsed.dest,
        port: sport,
    });
    bump_ttl(&TtlKey {
        victim: parsed.dest,
        ttl: parsed.ttl,
    });
    if let Some(bucket) = unsafe { fingerprint_bucket(start, end, &parsed) } {
        bump_fingerprint(&FingerprintKey {
            victim: parsed.dest,
            bucket,
        });
    }

    Some(parsed.source)
}

fn observe_egress(ctx: &TcContext) -> Option<()> {
    let start = ctx.data();
    let end = ctx.data_end();

    let parsed = unsafe { parse(start, end) }?;
    if !is_protected(&parsed.dest) {
        return None;
    }

    // Egress answers how much got through and nothing else, so it touches no
    // map that feeds detection.
    bump_counters(&parsed.dest, parsed.proto, false, 0);
    let ifindex = unsafe { (*(ctx.as_ptr() as *const __sk_buff)).ifindex };
    bump_iface(&IFACE_OUT, ifindex);
    Some(())
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
