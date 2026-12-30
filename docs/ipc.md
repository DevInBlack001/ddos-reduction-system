# IPC Wire Format

**Files:** `stage1/src/ipc.rs`, `stage2/config.py`

Each field below is also explained in plain language, with its name and byte
offset, in the [Explainer](explainer.md#every-field-in-order).

Stage 1 serialises a feature vector and sends it over a Unix domain socket at
`/run/ddos_stage1/stage1.sock`. It reports when a window is flagged, and on a
heartbeat otherwise so a quiet target keeps updating.

Each message is an 8 byte frame header followed by a 272 byte payload, little
endian. The header carries the marker `FLOD`, the protocol version (4) and the
payload length, so Stage 2 can tell a sensor from another release or another
program apart from a valid one. A frame with a wrong marker, version or length
is refused and the connection is closed with a log line naming the cause. Any
change to the field table raises the version.

| Offset | Size | Field | Description |
|-|-|-|-|
| 0 | 4 | `magic` | The bytes `FLOD` |
| 4 | 2 | `version` | Protocol version, `u16` (4 in this release) |
| 6 | 2 | `length` | Payload length in bytes, `u16` (272) |

The payload offsets below start at the first byte after this header.

| Offset | Size | Field | Description |
|-|-|-|-|
| 0 | 8 | `entropy` | Shannon source entropy |
| 8 | 8 | `ewma_rate` | Smoothed packet rate, pps |
| 16 | 8 | `mean_h` | Running mean of entropy |
| 24 | 8 | `mean_r` | Running mean of rate |
| 32 | 8 | `sigma_h` | Standard deviation of entropy |
| 40 | 8 | `sigma_r` | Standard deviation of rate |
| 48 | 8 | `proto_ratio` | TCP share, legacy |
| 56 | 8 | `dominant_ip_ratio` | Share from the busiest source |
| 64 | 8 | `timestamp` | Window close time |
| 72 | 8 | `proto_tcp` | TCP share |
| 80 | 8 | `proto_udp` | UDP share |
| 88 | 8 | `proto_icmp` | ICMP share |
| 96 | 8 | `proto_sctp` | SCTP share |
| 104 | 8 | `proto_gre` | GRE share |
| 112 | 8 | `proto_esp` | ESP share |
| 120 | 8 | `k_multiplier` | The boundary multiplier in force this window |
| 128 | 8 | `cooldown_counter` | Windows remaining in cooldown |
| 136 | 8 | `egress_rate` | pps that reached the protected host |
| 144 | 8 | `drop_ratio` | Share that never got through, 0.0 to 1.0 |
| 152 | 8 | `source_port_entropy` | Shannon entropy of source ports, V7 |
| 160 | 8 | `ttl_variance` | Variance of TTL / hop limit values, V7 |
| 168 | 8 | `fingerprint_diversity` | Shannon entropy of TCP SYN fingerprint buckets, V7 |
| 176 | 8 | `is_warmup` | `1.0` if this window's mean/sigma are still from Stage 1's warm-up period, `0.0` otherwise, V7 |
| 184 | 8 | `loss_ratio` | Share of the window's packets lost on the receive path, 0.0 to 1.0. `ewma_rate` is already scaled up for it, V12 |
| 192 | 8 | `syn_ratio` | TCP packets with SYN set and ACK clear, over TCP packets, V16 |
| 200 | 8 | `teardown_ratio` | TCP packets with FIN or RST set, over TCP packets, V16 |
| 208 | 8 | `flow_count` | Estimated distinct flows in the window, V16 |
| 216 | 8 | `flow_density` | Flows per packet, at most 1.0, V16 |
| 224 | 8 | `flow_persistence` | Share of the window's flows already alive in an earlier window, V16 |
| 232 | 8 | `flow_long_lived_share` | Share of the window's flows alive for at least `--flow-long-age-windows` windows, V16 |
| 240 | 16 | `dominant_ip` | Busiest source, IPv6 or mapped IPv4 |
| 256 | 16 | `victim_ip` | The protected host this window describes |

Python unpacks it with `struct.unpack('<30d16s16s', data)`. Version 4 added the six V16 fields after `loss_ratio`; the design is in [flow-state-scope.md](flow-state-scope.md).

## V15: The Interface Report

When the sensor captures several interfaces, it sends a second kind of frame on
the same socket about once a second: one reading per capture interface, so the
dashboard can show each interface beside the merged window. It does not change
the feature vector, and detection never reads it.

The frame header is the same 8 bytes, with the marker `FLOU`, its own version (2)
and the payload length. Stage 2 tells the two frame types apart by the marker. The
payload is a whole number of 64 byte records (at most 512, twice the sensor's
`--max-interfaces` ceiling of 256 per side), little endian:

| Offset | Size | Field | Description |
|-|-|-|-|
| 0 | 16 | `name` | Interface name, zero padded |
| 16 | 1 | `direction` | `0` ingress, `1` egress |
| 17 | 1 | `flags` | Bit 0: the interface is above its own boundary. Bit 1: its baseline has finished learning. Egress interfaces carry no flags |
| 18 | 6 | padding | Zero |
| 24 | 8 | `packets` | Cumulative packets seen on this interface, `u64` |
| 32 | 8 | `rate` | Packets per second since the previous report |
| 40 | 8 | `loss_ratio` | Share lost on the receive path, or `-1.0` when the backend cannot measure loss per interface (the kernel backend) |
| 48 | 8 | `baseline_mean` | The interface's own mean rate in packets per second, `0.0` on egress |
| 56 | 8 | `baseline_boundary` | The rate above which the interface counts as unusual, `0.0` on egress |

Python unpacks a record with `struct.unpack('<16sBB6xQdddd', data)`. Version 1 had
48 byte records without the flags and the two baseline fields, and the version
number is what lets a sensor and a Stage 2 from different releases refuse each other
with a clear message. A report with a wrong version, a length that is not a whole
number of records, or more than 512 records closes the connection with a log line,
the same as a bad window frame. The dashboard reads the latest report from
`GET /api/interface-readings`, which adds each interface's share of its side's rate,
the count of unusual ingress interfaces in the merged totals, and marks the readings
stale after 5 seconds without a report.

Each ingress interface keeps a rate baseline of its own (a Welford mean and standard
deviation, with the same floors and freeze escape as the merged rate). It is unusual
when its rate is above the mean plus `--interface-k` standard deviations
(default 4.0) after `--interface-warmup` readings (default 120, about two minutes).
The flag attributes a surge to an interface and logs a warning. The enforcement
decision still comes from the merged window. The baselines are saved in the
sensor's baseline file next to the per host baselines (same clean window rule and
same TTL), so a restart does not leave the interfaces without one for two minutes.

## V7: The Warm-up Flag

Stage 1 sends a `FeatureVector` on every warm-up window too, not just once
warm-up completes, so the dashboard has something to show from the first
window and does not sit blank for the first 200 windows. Those windows' `mean_h`,
`mean_r`, `sigma_h`, and `sigma_r` come from whatever few samples the
accumulator has seen so far, which is a long way short of a converged baseline: `sigma_r` in
particular can read far below `--rate-sigma-floor`, something a converged
baseline can never produce, since the floor only clamps it once the
accumulator is being evaluated live.

Stage 1 already excludes these windows from its own anomaly evaluation, the
same warm-up gate that keeps `window_is_clean()` from running early. `
is_warmup` carries that same fact to Stage 2, because Stage 2 does its own,
separate evaluation: the RandomForest and Isolation Forest, both trained
entirely on converged-baseline data, have never seen a value like
`sigma_r=0.0`, and read "unfamiliar" as "anomalous" while the window is still
warming up. Found in the simulated lab environment: five targets restarted together read as
`Anomalous` on 98.86% of windows during their warm-up period, on traffic
that was, by every other measure in the same report, unremarkable. Stage 2
now skips classification entirely on a warm-up window: `pred_class` stays
its default, `Normal`, the same "record but take no action" path an
ordinary Normal window already takes.

## V7: Features Invariant Under Address Forgery

`source_port_entropy`, `ttl_variance`, and `fingerprint_diversity` answer a
gap the rest of the vector has: every other feature here is derived from
source *address* behaviour, and a randomized source flood forges a
different address on nearly every packet, which raises `entropy` and lowers
`dominant_ip_ratio`. See
[detection.md](detection.md) for the full argument.

All three are computed from per window histograms keyed by the value
itself, port number, TTL, fingerprint bucket, never by source address.
Unlike `SOURCES`, none of the three need an operator configurable cap: port
space is 16 bit and TTL is 8 bit regardless of how many addresses or
packets a flood uses, and the fingerprint table is a small fixed set of
buckets (TCP option ordering plus a window size range, p0f style). It is not a
hash of arbitrary bytes.

`fingerprint_diversity` is `0.0` for a window with no TCP SYNs to
fingerprint, the same way `entropy` is `0.0` for an empty window: not
distinguishable from "very low diversity" on this field alone.

## Field Order Matters As Much As Size

Both sides hardcode the layout. A field inserted in the middle keeps the total
size correct while silently shifting the meaning of everything after it, which
produces plausible looking numbers rather than an error.

Any change to this table is a change to both stages in the same commit, and
both must be deployed together.

## Why Fields Are Written Manually

Fields are serialised one at a time with `byteorder` rather than transmuting
the struct. Rust may insert alignment padding that the Python side has no way
to know about, and a padding bug is invisible until the values are subtly
wrong.

## The Egress Sentinel

`egress_rate` and `drop_ratio` use `-1.0` to mean "not measured", not `0.0`.

An actual zero drop ratio is a meaningful reading: it says enforcement is
removing nothing. That has to stay distinguishable from having no egress sensor
configured at all. Stage 2 converts `-1.0` to `None` on receipt.

## Why k and Cooldown Are Transmitted

Earlier versions hardcoded these on the Python side. The moment `--k` was set
to anything other than the default, Stage 2's idea of the boundary silently
diverged from Stage 1's, and the divergence widened further during cooldown
recovery when Stage 1 halves its own multiplier.

Stage 2 now uses the transmitted values for its own boundary and threshold
checks, so the two stages cannot disagree about sensitivity.

## Derived Features

Three more features are computed in Stage 2 rather than sent over the wire:

| Feature | Formula |
|-|-|
| `delta_rate` | `ewma_rate - mean_r` |
| `delta_entropy` | `entropy - mean_h` |
| `dominant_rate` | `ewma_rate * dominant_ip_ratio` |

`dominant_rate` estimates the pps of the single busiest source. It feeds both
the classifier and the enforcement logic, computed once and shared.
