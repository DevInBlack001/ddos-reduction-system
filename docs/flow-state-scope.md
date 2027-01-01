# V16 scope: connection and flow state pressure

V16 detects low rate, distributed connection or flow exhaustion that volume
features miss: long lived or half open TCP connections, and low rate UDP
pseudo flows spread across many real sources. This file records the design of
part one (capture backends, wire format, Stage 2 parsing, training columns,
generators). Part two is traffic capture in the simulated lab environment,
retraining and validation; it needs the lab and is not built here.

## What is measured

Six per window values, per protected host, on both capture backends. Stage 1
computes them; the eBPF programs only accumulate counts.

| Field | Meaning |
|-|-|
| `syn_ratio` | TCP packets with SYN set and ACK clear, divided by TCP packets. 0 when the window has no TCP. |
| `teardown_ratio` | TCP packets with FIN or RST set, divided by TCP packets. 0 when the window has no TCP. |
| `flow_count` | Estimated distinct flows seen in the window. |
| `flow_density` | `flow_count` divided by the window's packets, at most 1. Near 1 means almost every packet opens a new flow (pseudo flows); low means a few flows carry the packets. |
| `flow_persistence` | Share of this window's flows that were already alive in an earlier window. |
| `flow_long_lived_share` | Share of this window's flows alive for at least `--flow-long-age-windows` windows. |

A flow is the tuple of source address, source port, destination port and
protocol toward one protected host. A half open build up reads as a high
`syn_ratio` with a low `teardown_ratio`. A slow connection hold reads as high
`flow_persistence` and `flow_long_lived_share` at a low rate. Low rate UDP
pseudo flows read as high `flow_count` and `flow_density` with low
persistence.

## How each value is computed

Both backends reduce a flow to a slot number with the same function,
`flow_slot()` in `stage1-common`, so the two backends agree on the same
traffic. The function mixes the host, source address, ports and protocol with a
random seed drawn at start, then takes the result modulo `--flow-slots`.

Pcap backend: the analysis thread hashes each ingress packet to a slot and
marks it active for the window. The SYN and teardown flags travel on
`PacketMeta`.

Kernel backend: the XDP program hashes the packet to a slot and counts it in a
new per CPU map, `FLOW_HIST`, keyed by (host, slot). It also counts SYN only and
FIN or RST packets in two new fields on the per host `Counters`. User space
drains both with the existing drain code and marks the slots active.

Stage 1 then keeps, per host, a table of `--flow-slots` entries. Each entry
holds an age (windows since the slot became active, saturating at 255) and an
idle count. At each window close:

1. Active slots with age 0 start at age 1. Active slots with age above 0
   continue (age plus 1) and their idle count resets.
2. Inactive slots with age above 0 count one idle window. Past
   `--flow-idle-windows` idle windows the slot clears to age 0; before that it
   keeps aging, so a connection that pauses briefly keeps its age.
3. `flow_count` is the linear counting estimate from the number of active slots,
   `persistence` counts active slots whose age before this window was above 0,
   and the long lived share counts active slots at or past
   `--flow-long-age-windows`.

Ages are counted in windows. A window closes after 0.5 to 1 second, so the
defaults below cover roughly 10 to 20 seconds of idle tolerance and 15 to 30
seconds of age. A keep alive sent every 10 to 15 seconds keeps its flow alive,
which a tolerance of 3 windows did not.

## Memory bound

The table is indexed by slot value, never by source or flow. Its size is
`--flow-slots` (default 16,384, at most 65,536) two byte entries per host, plus
a one bit per slot activity mark, however many addresses, ports or packets an
attacker sends. A host that is attacked cannot grow another host's table or its
own. Hosts are bounded by `--max-targets`, as for every other per host state.
Many flows landing in the same slot collide; the estimate saturates near
`slots * ln(slots)` and does not grow without limit, and the saturation is
documented as a limit in docs/detection.md.

The kernel map `FLOW_HIST` holds at most one entry per (host, slot) pair. Its
capacity is `--max-flow-entries` (default 262,144, the same as
`--max-port-entries`), a documented flag. When the map is full new pairs are
dropped and the active slot count for that window reads low, the same
behaviour `PORT_HIST` has. The status line reports `flow_slots` occupancy next
to `ports`.

## Wire format

The feature vector grows from 224 to 272 bytes and `WIRE_VERSION` goes from 3
to 4. The six new `f64` fields are appended directly after `loss_ratio`
(indexes 24 to 29), before the two 16 byte address fields, which stay last as
in every earlier change (a `<30d16s16s` unpack). Existing field offsets 0 to 23
do not move. Stage 2 rejects a frame with a different version, as before, so
Stage 1 and Stage 2 must be updated together.

Every place that states the size changes in the same commit: `stage1/src/ipc.rs`,
`stage2/config.py`, `docs/ipc.md`, the datapath integrity validation script and
the Stage 2 tests.

## Configuration

| Flag | Default | Meaning |
|-|-|-|
| `--flow-slots` | 16384 | Flow slots per host, 64 to 65,536. |
| `--flow-idle-windows` | 20 | Windows a flow may stay silent and keep its age. |
| `--flow-long-age-windows` | 30 | Age in windows at which a flow counts as long lived. |
| `--max-flow-entries` | 262144 | Kernel map entries for (host, slot) pairs. |

These are starting points, not measured optima. The lab capture in part two
sets them.

## Training columns

`--train-csv` writes the six columns between `timestamp` and `label`, and `label`
is always the last column. A file whose header differs from the current one
is not appended to: Stage 1 logs a warning and leaves training off, so rows with
a different column count never mix into an older file.

The trainers, the auto label path and the Stage 2 capture files
(`anomalous_capture.csv`, `pretraining_capture.csv`, `ddos_capture.csv`) keep
their current columns and feature set in part one. The deployed models do not
change until part two retrains on captured flow data. Stage 2 parses the six
fields, shows them on the dashboard and reports them through the metrics API.

## What stays unchanged

- Detection stays in user space. The eBPF programs accumulate counts only.
- The anomaly boundary logic, baselines, cooldown and the classifier inputs.
- The existing maps and their sizes. `Counters` gains two fields at the end.
- Frame header layout, magic, and the interface report frames.
- Egress packets never feed any of the new values.

## Decisions to review

- The new wire fields sit before the address fields, matching how earlier fields
  were added,.
- The six columns come before `label` in the Stage 1 training CSV, so `label` stays last.
- The Stage 2 capture files and the trainers are untouched until part two.
- Flow identity uses source address, source port, destination port and
  protocol. A host behind NAT shares a source address, so many connections from
  one NAT still count as many flows through their ports.
- Slot hashing uses a per start random seed, so slot numbers differ between
  runs and between backends; only counts and shares are comparable.

## Limits

- Collisions: the estimate saturates when active flows approach the slot count.
- Ingress only: a half open connection is seen as a SYN without the later ACK
  only through the ratios, since Stage 1 does not see the host's replies.
- Age is in windows, and a window is 0.5 to 1 second, so durations are
  approximate and shift under very light traffic.
- Long lived flows below the idle tolerance that never send a packet inside it
  restart at age 1. Keep alive intervals longer than the tolerance are missed
  until `--flow-idle-windows` is raised.
- Validation in the simulated lab environment is pending (part two).
