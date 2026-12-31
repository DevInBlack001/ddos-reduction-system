//! Types shared between the BPF programs and the user space loader.
//!
//! Every type here crosses the kernel boundary as raw bytes in a map, so all
//! of them are `repr(C)` with explicit padding. A field added on one side and
//! not the other reads as garbage rather than as an error.
//!
//! Addresses are always 16 bytes. IPv4 is stored IPv4 mapped, matching what
//! the feature vector already puts on the wire, so one key type covers both
//! families.

#![no_std]

/// An address in the 16 byte form used everywhere in this crate.
pub type Addr = [u8; 16];

/// Build the IPv4 mapped form of an IPv4 address.
///
/// `octets` are in wire order. A header field holding the address as a `u32`
/// already stores those bytes, so `to_ne_bytes` is the correct way to recover
/// them, not `to_be_bytes`.
/// Written as one literal rather than zeroing an array and then filling it.
/// The zero and fill form compiles to a `memset`, which BPF has no
/// implementation of, so the program fails to link.
#[inline(always)]
pub fn v4_mapped(octets: [u8; 4]) -> Addr {
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff,
        octets[0], octets[1], octets[2], octets[3],
    ]
}

/// How many leading bits of an IPv4 prefix become in the mapped form.
pub const V4_MAPPED_PREFIX_OFFSET: u32 = 96;

/// Which side a counter belongs to. Ingress drives detection; egress only
/// answers how much traffic got through.
pub const DIR_INGRESS: u8 = 0;
pub const DIR_EGRESS: u8 = 1;

/// One protected host's counters for the current window.
///
/// Both programs update this. User space drains and zeroes it when the window
/// closes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Counters {
    /// Packets that arrived for this host.
    pub ingress_packets: u64,
    /// Packets forwarded on toward it, counted on the egress hook.
    pub egress_packets: u64,
    pub tcp: u64,
    pub udp: u64,
    pub icmp: u64,
    pub sctp: u64,
    pub gre: u64,
    pub esp: u64,
    pub other: u64,
    /// V16: TCP packets with SYN set and ACK clear (connection attempts).
    pub tcp_syn: u64,
    /// V16: TCP packets with FIN or RST set (connection teardown).
    pub tcp_teardown: u64,
}

/// Key for the per source histogram that entropy is computed from.
///
/// Entropy is per protected host, so the host is part of the key rather than
/// having one map per host.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SourceKey {
    pub victim: Addr,
    pub source: Addr,
}

/// Rows in the source Count-Min Sketch, in the kernel and in user space.
pub const SKETCH_ROWS: usize = 4;

/// Index into one row of the source sketch for a (victim, source) pair.
///
/// Mixes the 32 key bytes with a per row seed that user space draws at random
/// when it loads the object, so an attacker cannot aim sources at one cell.
///
/// Reads the key as four 64 bit words through a pointer. Copying the bytes
/// into temporaries instead cost the BPF program 270 bytes of stack, which the
/// verifier rejects once added to the caller's frame.
#[inline(always)]
pub fn sketch_cell(key: &SourceKey, seed: u64, width: u32) -> u32 {
    let words = key as *const SourceKey as *const u64;
    let mut h = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut i = 0;
    while i < 4 {
        // SourceKey is 32 bytes of u8 arrays with no padding, so every word
        // is in bounds. Alignment is 1, hence the unaligned read.
        let w = unsafe { core::ptr::read_unaligned(words.add(i)) };
        h = (h ^ w).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
        h ^= h >> 32;
        i += 1;
    }
    ((h >> 16) as u32) % width
}

/// Key for the flow table behind the dashboard's network map.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub source: Addr,
    pub victim: Addr,
    pub dst_port: u16,
    pub proto: u8,
    /// Explicit, so the struct has no implicit padding to leak stack bytes
    /// into the map.
    pub _pad: u8,
}

/// Key for the per source port histogram, V7's port entropy feature.
///
/// Keyed by the port value itself, not by source address: port space is 16
/// bit and fixed regardless of how many addresses or packets a flood uses,
/// unlike `SourceKey`, which an attacker can fill by spreading across
/// addresses.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortKey {
    pub victim: Addr,
    pub port: u16,
}

/// Key for the per TTL histogram, V7's TTL variance feature. Same value
/// keyed reasoning as `PortKey`: TTL is an 8 bit field, fixed regardless of
/// attacker address or packet volume.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TtlKey {
    pub victim: Addr,
    pub ttl: u8,
}

/// Key for the per TCP fingerprint bucket histogram, V7's fingerprint
/// diversity feature. The bucket is a small fixed table index (option
/// ordering, p0f style), not a hash of arbitrary option bytes, so it needs
/// no larger a key space than `TtlKey`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FingerprintKey {
    pub victim: Addr,
    pub bucket: u8,
}

/// Key for the per flow slot histogram, V16's flow state features. The slot is
/// a hash of the flow reduced modulo the slot count, so its range is fixed by
/// `--flow-slots` regardless of how many addresses or ports a flood uses.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowSlotKey {
    pub victim: Addr,
    pub slot: u16,
}

/// TCP flag bits as they sit in the flags byte of the header.
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

/// What a TCP packet's flags say about connection state, V16.
pub const TCP_STATE_NONE: u8 = 0;
/// SYN set, ACK clear: a connection attempt.
pub const TCP_STATE_SYN: u8 = 1;
/// FIN or RST set: a connection ending.
pub const TCP_STATE_TEARDOWN: u8 = 2;

/// Classify a TCP flags byte. A SYN with RST set counts as teardown.
#[inline(always)]
pub fn tcp_state(flags: u8) -> u8 {
    if flags & (TCP_FIN | TCP_RST) != 0 {
        TCP_STATE_TEARDOWN
    } else if flags & TCP_SYN != 0 && flags & TCP_ACK == 0 {
        TCP_STATE_SYN
    } else {
        TCP_STATE_NONE
    }
}

/// Eight bytes of an address starting at `half * 8`, little endian.
/// Written with constant indices so the BPF verifier sees no bounds checks.
#[inline(always)]
fn addr_word(a: &Addr, half: usize) -> u64 {
    let o = half * 8;
    (a[o] as u64)
        | (a[o + 1] as u64) << 8
        | (a[o + 2] as u64) << 16
        | (a[o + 3] as u64) << 24
        | (a[o + 4] as u64) << 32
        | (a[o + 5] as u64) << 40
        | (a[o + 6] as u64) << 48
        | (a[o + 7] as u64) << 56
}

/// Slot number of one flow toward one protected host, V16.
///
/// Both capture backends call this, so the same traffic lands in the same slot
/// on either. `seed` is drawn at random when the sensor starts so an attacker
/// cannot aim flows at one slot. `slots` must be at least 1.
#[inline(always)]
pub fn flow_slot(
    victim: &Addr,
    source: &Addr,
    source_port: u16,
    dest_port: u16,
    proto: u8,
    seed: u64,
    slots: u32,
) -> u16 {
    let mut h = seed ^ 0x9E37_79B9_7F4A_7C15;
    h = (h ^ addr_word(victim, 0)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 32;
    h = (h ^ addr_word(victim, 1)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 32;
    h = (h ^ addr_word(source, 0)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 32;
    h = (h ^ addr_word(source, 1)).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 32;
    let tail = (source_port as u64) | (dest_port as u64) << 16 | (proto as u64) << 32;
    h = (h ^ tail).wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    h ^= h >> 32;
    // max(1) keeps the divisor provably nonzero, so no panic path reaches the verifier.
    (((h >> 16) as u32) % slots.max(1)) as u16
}

// Safety: all key types are plain data with no padding and no invalid bit
// patterns, which is what aya requires to move them through a map.
#[cfg(feature = "user")]
unsafe impl aya::Pod for Counters {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for SourceKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for PortKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for TtlKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FingerprintKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for FlowSlotKey {}

/// IP protocol numbers, compared as raw bytes. Wire bytes are never loaded
/// into an enum, since a value outside its variants is undefined behaviour.
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_GRE: u8 = 47;
pub const PROTO_ESP: u8 = 50;
pub const PROTO_ICMPV6: u8 = 58;
pub const PROTO_SCTP: u8 = 132;
pub const PROTO_HOPOPTS: u8 = 0;
pub const PROTO_ROUTING: u8 = 43;
pub const PROTO_FRAGMENT: u8 = 44;
pub const PROTO_AH: u8 = 51;
pub const PROTO_DSTOPTS: u8 = 60;

/// Length in bytes of an IPv4 header from its IHL field (in 32 bit words).
/// `None` for the values below the 20 byte minimum, which no valid packet has.
#[inline(always)]
pub fn ipv4_header_len(ihl_words: u8) -> Option<usize> {
    if ihl_words < 5 {
        None
    } else {
        Some(ihl_words as usize * 4)
    }
}

/// Whether an IPv4 packet carries a transport header at the offset the IHL
/// gives. `frag_field` is the 16 bit flags and fragment offset field in host
/// order. A fragment, first or later, is treated as having none: later
/// fragments hold payload bytes where a header would be, and the pcap backend's
/// parser drops the transport of a first fragment too, so both backends agree.
#[inline(always)]
pub fn ipv4_carries_transport(frag_field: u16) -> bool {
    frag_field & 0x3FFF == 0
}

/// Length in bytes of an IPv6 extension header that has a length field:
/// hop by hop, routing and destination options count 8 byte units beyond the
/// first, and the authentication header counts 4 byte units beyond two.
/// `None` for any other next header value.
#[inline(always)]
pub fn ipv6_ext_len(next_hdr: u8, len_field: u8) -> Option<usize> {
    match next_hdr {
        PROTO_HOPOPTS | PROTO_ROUTING | PROTO_DSTOPTS => Some((len_field as usize + 1) * 8),
        PROTO_AH => Some((len_field as usize + 2) * 4),
        _ => None,
    }
}

/// Whether an IPv6 fragment header describes an unfragmented position. The
/// offset sits in the top 13 bits of the field and the more fragments flag in
/// the lowest bit; any fragment is treated as having no transport header, as
/// for IPv4.
#[inline(always)]
pub fn ipv6_fragment_carries_transport(frag_field: u16) -> bool {
    frag_field & 0xFFF9 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_ihl_below_five_is_not_a_valid_header_length() {
        assert_eq!(ipv4_header_len(4), None);
        assert_eq!(ipv4_header_len(0), None);
    }

    #[test]
    fn the_ihl_counts_words_so_options_lengthen_the_header() {
        assert_eq!(ipv4_header_len(5), Some(20));
        assert_eq!(ipv4_header_len(15), Some(60));
    }

    #[test]
    fn only_an_unfragmented_ipv4_packet_carries_a_transport_header() {
        assert!(ipv4_carries_transport(0x0000));
        assert!(ipv4_carries_transport(0x4000), "dont fragment alone is not a fragment");
        assert!(!ipv4_carries_transport(0x2000), "first fragment");
        assert!(!ipv4_carries_transport(0x0064), "later fragment");
        assert!(!ipv4_carries_transport(0x2064));
    }

    #[test]
    fn ipv6_extension_headers_report_their_length() {
        assert_eq!(ipv6_ext_len(PROTO_HOPOPTS, 0), Some(8));
        assert_eq!(ipv6_ext_len(PROTO_ROUTING, 1), Some(16));
        assert_eq!(ipv6_ext_len(PROTO_DSTOPTS, 255), Some(2048));
        assert_eq!(ipv6_ext_len(PROTO_AH, 4), Some(24));
    }

    #[test]
    fn a_transport_or_unknown_next_header_is_not_an_extension_header() {
        assert_eq!(ipv6_ext_len(PROTO_TCP, 0), None);
        assert_eq!(ipv6_ext_len(PROTO_FRAGMENT, 0), None);
        assert_eq!(ipv6_ext_len(250, 0), None);
    }

    #[test]
    fn an_ipv6_fragment_with_an_offset_or_more_fragments_has_no_transport() {
        assert!(ipv6_fragment_carries_transport(0x0000));
        assert!(!ipv6_fragment_carries_transport(0x0001), "more fragments");
        assert!(!ipv6_fragment_carries_transport(0x0008), "offset 1");
    }
}

#[cfg(test)]
mod sketch_tests {
    use super::*;

    #[test]
    fn a_cell_index_stays_inside_the_row() {
        let v = v4_mapped([192, 0, 2, 1]);
        for n in 0..1000u32 {
            let s = v4_mapped(n.to_be_bytes());
            assert!(sketch_cell(&SourceKey { victim: v, source: s }, 7, 8192) < 8192);
        }
    }

    #[test]
    fn different_seeds_place_the_same_source_differently() {
        let v = v4_mapped([192, 0, 2, 1]);
        let moved = (0..200u32)
            .filter(|n| {
                let s = v4_mapped(n.to_be_bytes());
                let k = SourceKey { victim: v, source: s };
                sketch_cell(&k, 1, 8192) != sketch_cell(&k, 2, 8192)
            })
            .count();
        assert!(moved > 190);
    }

    #[test]
    fn sources_spread_evenly_across_cells() {
        let v = v4_mapped([192, 0, 2, 1]);
        let mut cells = [0u32; 64];
        for n in 0..6400u32 {
            let s = v4_mapped(n.wrapping_mul(2654435761).to_be_bytes());
            cells[sketch_cell(&SourceKey { victim: v, source: s }, 99, 64) as usize] += 1;
        }
        assert!(cells.iter().all(|c| *c > 50 && *c < 160));
    }
}

#[cfg(test)]
mod flow_state_tests {
    use super::*;

    #[test]
    fn a_syn_without_ack_is_a_connection_attempt() {
        assert_eq!(tcp_state(TCP_SYN), TCP_STATE_SYN);
    }

    #[test]
    fn a_syn_ack_is_not_a_connection_attempt() {
        assert_eq!(tcp_state(TCP_SYN | TCP_ACK), TCP_STATE_NONE);
    }

    #[test]
    fn fin_and_rst_both_count_as_teardown() {
        assert_eq!(tcp_state(TCP_FIN | TCP_ACK), TCP_STATE_TEARDOWN);
        assert_eq!(tcp_state(TCP_RST), TCP_STATE_TEARDOWN);
        assert_eq!(tcp_state(TCP_SYN | TCP_RST), TCP_STATE_TEARDOWN);
    }

    #[test]
    fn a_plain_ack_carries_no_connection_state() {
        assert_eq!(tcp_state(TCP_ACK), TCP_STATE_NONE);
        assert_eq!(tcp_state(0), TCP_STATE_NONE);
    }

    #[test]
    fn the_same_flow_always_lands_in_the_same_slot() {
        let v = v4_mapped([192, 0, 2, 1]);
        let s = v4_mapped([198, 51, 100, 7]);
        let a = flow_slot(&v, &s, 40000, 443, PROTO_TCP, 5, 16_384);
        let b = flow_slot(&v, &s, 40000, 443, PROTO_TCP, 5, 16_384);
        assert_eq!(a, b);
    }

    #[test]
    fn a_zero_slot_count_maps_to_slot_zero_instead_of_panicking() {
        let v = v4_mapped([192, 0, 2, 1]);
        let s = v4_mapped([198, 51, 100, 7]);
        assert_eq!(flow_slot(&v, &s, 40000, 443, PROTO_TCP, 5, 0), 0);
    }

    #[test]
    fn a_slot_stays_below_the_slot_count() {
        let v = v4_mapped([192, 0, 2, 1]);
        for n in 0..2000u32 {
            let s = v4_mapped(n.to_be_bytes());
            assert!((flow_slot(&v, &s, n as u16, 80, PROTO_UDP, 9, 100) as u32) < 100);
        }
    }

    #[test]
    fn changing_any_part_of_the_flow_changes_the_slot_for_most_flows() {
        let v = v4_mapped([192, 0, 2, 1]);
        let mut moved = [0u32; 4];
        for n in 0..200u32 {
            let s = v4_mapped(n.wrapping_mul(2654435761).to_be_bytes());
            let base = flow_slot(&v, &s, 1000, 80, PROTO_TCP, 3, 65_536);
            moved[0] += (flow_slot(&v, &s, 1001, 80, PROTO_TCP, 3, 65_536) != base) as u32;
            moved[1] += (flow_slot(&v, &s, 1000, 81, PROTO_TCP, 3, 65_536) != base) as u32;
            moved[2] += (flow_slot(&v, &s, 1000, 80, PROTO_UDP, 3, 65_536) != base) as u32;
            moved[3] += (flow_slot(&v, &s, 1000, 80, PROTO_TCP, 4, 65_536) != base) as u32;
        }
        assert!(moved.iter().all(|m| *m > 190), "{moved:?}");
    }

    #[test]
    fn flows_spread_evenly_across_slots() {
        let v = v4_mapped([192, 0, 2, 1]);
        let mut cells = [0u32; 64];
        for n in 0..6400u32 {
            let s = v4_mapped(n.wrapping_mul(2654435761).to_be_bytes());
            cells[flow_slot(&v, &s, 1234, 80, PROTO_TCP, 99, 64) as usize] += 1;
        }
        assert!(cells.iter().all(|c| *c > 50 && *c < 160));
    }
}
