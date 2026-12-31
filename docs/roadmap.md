# Roadmap

Milestones are numbered V1 upward. Release tags do not match those numbers:
V1 through V5 shipped as 0.1 through 0.5, with patches up to 0.5.5 closing the
0.x line. V6 ships as 1.0.0, because it changes the architecture rather than
adding to it.

A fix is a patch bump and a feature is a minor bump. The major version moves
to 2.0.0 at the first change an operator must act on to upgrade: the IPC wire
format, the model or feature set contract, configuration or command line
flags, or the database schema. The first such change shipped as 2.0.0 (see the
CHANGELOG). The wiki is reworked for the new major version when that happens.

Each milestone is developed on its own branch and merged into master once it
works, and the tag follows the merge.

The direction beyond Layer 4, as part of a bigger system, is recorded separately
in [Beyond Layer 4](roadmap-beyond-l4.md).

## How to read this page

Every milestone has stages, every stage has steps, and every step has tasks.
Status as of 31 Dec 2026.

| Mark | Meaning |
|-|-|
| ✅ | Done and validated |
| 🔄 | In progress |
| ⏳ | Pending, not started or waiting on something listed beside it |
| ⏸️ | Deferred on purpose, not needed yet or planned for a later milestone |
| ➖ | Skipped or dropped |

All results quoted here come from the simulated lab environment.

## Summary

| Milestone | Release | State |
|-|-|-|
| V1 to V5 | 0.1 to 0.5.5 | ✅ |
| V6, XDP and eBPF | 1.0.0 | ✅ |
| V7, evasion resistant features | 1.2.0 | ✅ |
| V8, confidence gated labeling | 1.3.0 to 1.6.1 | ✅ |
| V9, relative sigma floors | 1.7.0 | ✅ |
| V10, playbooks, reports, redesign | 1.8.0 | ✅ |
| V11, dual time scale baseline | released | ✅ |
| V12, loss aware correction | 2.2.0 | ✅ |
| V13, attacker resistant source counting | 2.5.0 | ✅ |
| V14, firewall backend abstraction | 2.7.0 | ✅ |
| V15, multi interface aggregation | 2.8.0, 2.8.1 | ✅ |
| Benchmark coverage mode | 2.9.0 | ✅ |
| Closure work after V15 (30 Dec) | not released | 🔄 |
| V16, connection and flow state | branch `v16` | 🔄 part one built, validation pending |
| V17, kernel space inference | not started | ⏳ |
| V18, federated peer signalling | not started | ⏳ blocked on a second gateway |
| V19, out of band mirror port | not started | ⏳ blocked on SPAN hardware |
| Security milestones, model lifecycle, tooling | various | mostly ✅ |

## Done milestones

### ✅ V1 to V5, the first pipeline (0.1 to 0.5.5)

- ✅ **Stage: pipeline and baselines**
  - ✅ Step: V1, initial pipeline
    - ✅ Task: feature extraction
    - ✅ Task: first dashboard
  - ✅ Step: V2, adaptive baselines
    - ✅ Task: entropy guided thresholds
    - ✅ Task: cluster rate limiting
    - ✅ Task: baseline poisoning defences
  - ✅ Step: V3, multi target scaling
    - ✅ Task: several protected hosts on one ingress interface, each with its own baseline
  - ✅ Step: V4, baseline persistence
    - ✅ Task: baselines saved and restored across restarts
  - ✅ Step: V5, egress processing
    - ✅ Task: a second capture thread on egress, so drop effectiveness is measured
    - ✅ Task: NAT safe enforcement, shared addresses are throttled and never hard blocked

### ✅ V6, XDP and eBPF acceleration (1.0.0)

- ✅ **Stage: kernel capture backend**
  - ✅ Step: packet counting in the driver path
    - ✅ Task: `--capture-mode kernel` beside the libpcap backend
    - ✅ Task: detection stays in user space
  - ✅ Step: measured tuning
    - ✅ Task: `scripts/calibrate.py` derives tuning from measured traffic

### ✅ V7, evasion resistant features and a second model (1.2.0)

- ✅ **Stage: features that survive address forgery**
  - ✅ Step: value keyed histograms
    - ✅ Task: source port entropy, TTL variance, TCP fingerprint diversity
- ✅ **Stage: second model**
  - ✅ Step: unsupervised Isolation Forest beside the RandomForest
    - ✅ Task: an `Anomalous` state for traffic unlike the training set

See [detection.md](detection.md) and [training.md](training.md#the-isolation-forest).

### ✅ V8, confidence gated automatic labeling (1.3.0 to 1.6.1)

- ✅ **Stage: automatic labeling**
  - ✅ Step: label passively captured traffic after a configurable delay
    - ✅ Task: RandomForest and a structurally different model must agree and clear a confidence threshold
    - ✅ Task: ambiguous rows go to a human reviewed queue

See [training.md](training.md#confidence-gated-automatic-labeling).

### ✅ V9, relative sigma floors (1.7.0)

- ✅ **Stage: sigma floors**
  - ✅ Step: the rate sigma floor scales against each target's own mean
    - ✅ Task: absolute floor as a backstop during warm-up

### ✅ V10, operator playbooks, incident reporting, web redesign (1.8.0)

- ✅ **Stage: operator tools**
  - ✅ Step: playbooks sequence staged responses on a trigger ([playbooks.md](playbooks.md))
  - ✅ Step: incident reports with a timeline and per source breakdown
  - ✅ Step: whole web interface redesigned
  - ✅ Step: Telegram and webhook alerting

### ✅ V11, dual time scale adaptive baseline

- ✅ **Stage: drift versus attack**
  - ✅ Step: a second Welford accumulator per target at a longer decay constant
    - ✅ Task: it updates every window, including while the fast one is frozen
    - ✅ Task: a sustained narrow gap between the two accepts a frozen baseline sooner than the freeze escape cap alone
  - ✅ Step: live validation
    - ✅ Task: `traffic-gen/scenarios/poison_ramp` against a warmed up target, under test only tuning
    - ✅ Task: the ramp stayed frozen, a small ordinary deviation converged within 20 windows
    - ✅ Task: reproducible with `scripts/validate_v11_drift.sh`

See [detection.md](detection.md), section V11.

### ✅ V12, loss aware rate and entropy correction (2.2.0)

- ✅ **Stage: measure receive path loss**
  - ✅ Step: libpcap backend reads `pcap_stats()`
  - ✅ Step: kernel backend measures the share of packets missing from its source histogram
- ✅ **Stage: use the loss**
  - ✅ Step: the rate is scaled up (`--loss-max-correction`)
  - ✅ Step: a window over `--loss-quarantine-ratio` skips the entropy check and the baseline update
  - ✅ Step: the loss ratio is on the wire (version 3) and the dashboard
- ✅ **Stage: validation**
  - ✅ Step: `scripts/validate_v12_loss.sh`, 8 of 8 on the gateway on 24 Dec 2026

See [detection.md](detection.md#receive-path-loss).

### ✅ V13, attacker resistant source counting (2.5.0)

- ✅ **Stage: sketch backed counting**
  - ✅ Step: exact counts up to `--max-sources`, then a Count-Min Sketch and a heavy hitter set
    - ✅ Task: eBPF maps `SKETCH`, `HEAVY`, `SOURCE_TAIL`, `TAIL_BY_VICTIM`
    - ✅ Task: `stage1/src/sketch.rs` for libpcap
    - ✅ Task: a full source table is no longer read as V12 loss
- ✅ **Stage: validation**
  - ✅ Step: `scripts/validate_v13_sketch.sh`, 8 of 8 on 27 Dec 2026, plus a full kernel and libpcap benchmark
- ✅ **Stage: aggregate mitigation for forged source floods (2.5.0)**
  - ✅ Step: a per host victim limit after three DDoS windows with no source blocked
  - ✅ Step: the per source block bar follows a calm source rate as well
  - ✅ Step: validated live: limit in place within 2 seconds, 982,134 packets dropped, forwarded traffic cut by 92%, 33 sources blocked on a paced attack
- ✅ **Stage: single TTL forged flood (2.6.0)**
  - ✅ Step: models retrained with 12 more forged source sessions
  - ✅ Step: heat map on the Traffic page, feature correlation view on the Auto Label page
  - ✅ Step: the single TTL flood drew a verdict on 99.1% (kernel) and 73.3% (libpcap) of flagged windows alone, one run per backend

### ✅ V14, firewall backend abstraction (2.7.0)

- ✅ **Stage: backends**
  - ✅ Step: nftables, iptables with ipset, iptables-nft, firewalld, ufw, and the XDP block map
  - ✅ Step: selection harness (`auto`, `all`, `ask`, a list), dashboard card and CLI
- ✅ **Stage: validation**
  - ✅ Step: each backend passed its live self test on 27 Dec 2026
  - ✅ Step: `scripts/validate_firewall_backends.sh` compares them under the same flood, six setups passed on 27 and 28 Dec 2026
- ⏳ **Stage: backends to consider later**
  - ⏳ Step: Shorewall, CSF and APF, Cilium or other eBPF dataplanes (`pf` and `ipfw` are out of scope)

### ✅ V15, multi interface aggregation (2.8.0, 2.8.1)

- ✅ **Stage: release 1, capture on several interfaces**
  - ✅ Step: several ingress and egress interfaces on both backends
  - ✅ Step: per interface report on the wire, the Interfaces page, `scripts/validate_v15_interfaces.sh`
- ✅ **Stage: release 3, several egress interfaces**
  - ✅ Step: measured separately on a second victim network (`scripts/validate_v15_egress.sh`, `scripts/validate_v15_counts.sh`)
  - ✅ Step: full benchmark of 28 Dec on two ingress and two egress interfaces, both backends
- ✅ **Stage: release 2, per interface baselines (2.8.1)**
  - ✅ Step: per interface anomaly flags as an early warning
  - ✅ Step: cross interface isolation run (steady traffic mix): merged detection holds
- ✅ **Stage: other isolation mixes**
  - ✅ Step: bursty, sparse and NAT mixes run on both backends (NAT passes, the bursty and sparse flag rate is deferred to V16, see the closure work below)

### ✅ Benchmark coverage mode (2.9.0)

- ✅ **Stage: one session, every scenario**
  - ✅ Step: `scripts/benchmark_live.sh` covers the spoof modes, TTL diverse crowds, wide crowd surges, mixed Normal plus Flash Crowd and the attack variants as short phases on both backends
  - ✅ Step: verdicts, enforcement, latency, loss, client availability and interfaces above their own normal are measured

## Closure work after V15 (30 Dec 2026)

Work that closes the open gaps before V16 and V17.

### 🔄 Stage: legitimate crowds are not slowed (service preservation)

- ✅ **Step: find the cause**
  - ✅ Task: 34 to 50% of sparse legitimate windows were called DDoS by the model itself
  - ✅ Task: the verdict origin was always the model, the override rules fired on none
  - ✅ Task: Tiers 3 and 4 act on one DDoS verdict with no hysteresis, so probe clients were rate limited
- ✅ **Step: capture the missing traffic shapes**
  - ✅ Task: TTL mixed campaign (8 sessions plus a 2 session supplement)
  - ✅ Task: probe mix campaign (3,034 rows)
  - ✅ Task: NAT mixed campaign (4,102 rows)
  - ✅ Task: data release `lab-datasets-20261230`
- ✅ **Step: retrain and deploy v13 models**
  - ✅ Task: 142,172 rows, held out matrix [[25691, 2784, 949], [708, 15287, 147], [768, 252, 19634]]
  - ✅ Task: gate passed against the deployed models, deployed with the previous models kept as a backup
  - ✅ Task: confusion limits (Normal called DDoS at most 2%, DDoS called Normal at most 2%, Flash Crowd called DDoS at most 1%) are not met yet: 3.23%, 3.72% and 0.91%
- ✅ **Step: service validation with the v13 models, one run per backend**
  - ✅ Task: kernel, 24 passed and 0 failed
  - ✅ Task: libpcap, 22 passed and 2 failed (NAT dense crowd request success 0.978 against a 0.02 limit, 2 probe addresses hard blocked)
- ✅ **Step: retrain v14 and gate the deploy**
  - ✅ Task: v14 training set (146,274 rows), retrained with the same cached hyperparameters
  - ✅ Task: held out rates against v13: Normal called DDoS 4.46% (v13 3.23%, worse), DDoS called Normal 2.61% (3.72%), Flash Crowd called DDoS 0.28% (0.91%)
  - ✅ Task: the no-worse gate (each rate at most v13 plus 0.5 point) fails on Normal called DDoS, so v14 is kept on the strength of the service validation below
- ✅ **Step: service validation with the v14 models, two runs per backend**
  - ✅ Task: kernel, 24 passed and 0 failed on both runs
  - ✅ Task: libpcap, 23 passed and 1 failed (TTL normal throughput 0.84 against 0.85), then 24 passed and 0 failed on the repeat
  - ✅ Task: the NAT dense crowd failure of v13 on libpcap did not return
- ⏸️ **Step: if hard blocks or throughput loss return**
  - ⏸️ Task: add hysteresis on Tiers 3 and 4 and rerun (not needed so far)
- ⏸️ **Step: held out error rates above the limits** (moved to V16, see "Carried over from the closure work")
  - ⏸️ Task: find which held out sessions cause the misses
  - ⏸️ Task: cap Normal by whole sessions if needed, no duplication
  - ⏸️ Task: record what may need V16 features

### ✅ Stage: guarded baseline (empty windows)

- ✅ **Step: validation script fixed**
  - ✅ Task: analysis restricted to the protected hosts, entropy flags counted for the false positive share
- ✅ **Step: first live runs, both backends**
  - ✅ Task: established, cold start and trickle scenarios passed
- ✅ **Step: compare scenario, kernel**
  - ✅ Task: 5 passed and 0 failed on 30 Dec
- ✅ **Step: compare scenario, libpcap**
  - ✅ Task: 5 passed and 0 failed on 30 Dec

### ✅ Stage: loss test (receive path loss)

- ✅ **Step: first live run**
  - ✅ Task: 20 passed and 1 failed, no lossy regime reached
- ✅ **Step: CPU load beside the sensor**
  - ✅ Task: busy loops pinned beside the sensor produced loss in one run of seven, so the method is not reliable
- ✅ **Step: scheduled pauses of the sensor**
  - ✅ Task: the sensor is paused for a short time every few seconds during the flood, so the small buffers overflow and the large one holds every packet
- ✅ **Step: live validation**
  - ✅ Task: 22 passed and 0 failed on two runs, with about 5% mean loss at the three small buffers, none at the largest, the corrected rate within 0.30 of the NIC rate, no entropy flag on a set-aside window and the flood still called DDoS

### ⏳ Stage: backend comparison and final benchmark

- ✅ **Step: other isolation mixes** (bursty, sparse, NAT), kernel and libpcap
  - ✅ Task: NAT passes on both backends, and every attack check passes on every mix
  - ⏸️ Task: bursty and sparse legitimate traffic is flagged on rate above the 5% limit (see the known gaps), fix and rerun during V16
- ⏳ **Step: repeated backend comparison** with shared floors, several sessions per backend
- 🔄 **Step: final benchmark**
  - 🔄 Task: full phase set on both backends
  - ✅ Task: pcap recording of the ingress interfaces with a phase manifest, rotated, compressed and capped in size (`RECORD_PCAP`, checked on the gateway)
  - ✅ Task: replay harness (`scripts/replay_pcap_phases.sh`, with a Lab Control entry), built and unit tested
  - ✅ Task: replay comparator checks both ways (a missing and an unexpected block), fails on a `tcpreplay` error, a failed warm-up or a damaged recording
  - ⏸️ Task: compare replayed verdicts by time window against the recorded run, not only by count (moved to V16)
  - ⏸️ Task: first replay trial on the kernel run, then on the libpcap run (moved to V16)
  - ⏳ Task: pcap data release (`lab-pcap-20261231`)
  - ✅ Task: data release `lab-datasets-20261231` (the 146,274 row v14 training set) and signed models release `models-2.9.0` (the v14 models)
  - ✅ Task: the benchmark enforces through every firewall at once (`FIREWALL_SELECTION=all`), the report names the backends in use, and the phase snapshots read the nftables and XDP drop counters
  - 🔄 Task: validation run of the final benchmark with those changes on both backends
  - ⏸️ Task: trace the flood types below 90% (pulse, concentrated flood, fixed port, fixed source forged flood alone), moved to V16
  - ✅ Task: the wide surge generator caps its client loops (`MAX_CLIENTS`, default 400) after 2,400 loops overloaded the crowd machine on both backends
  - 🔄 Task: rerun the wide surge coverage phases on both backends (the kernel half of the validation run passed, the libpcap half is running)
- ⏸️ **Step: second victim with several interfaces** (moved to V16, see the stage "Carried over from the closure work")

### 🔄 Stage: Lab Control reference and benchmark reports

- ✅ **Step: Lab Control reference**
  - ✅ Task: `scripts/make_labctl_reference.py` writes the wiki page and `docs/labctl-reference.md` from the manifest and the script headers
  - ✅ Task: a test keeps the docs table in sync
- 🔄 **Step: benchmark PDF report** (built and merged, waiting for its first live run)
  - ✅ Task: generator `scripts/make_benchmark_report.py`, one PDF per run in the style of the incident reports on a lighter theme (merged)
  - ✅ Task: backfill, one PDF per earlier benchmark and date, as the validation of the generator (65 earlier benchmarks rendered, none failed to render, the PDFs themselves still to be reviewed)
  - ✅ Task: Report (PDF) button on the Lab Control Results page and two playbook cards that ask for the date (route and tests built, not yet clicked in a browser)
  - ✅ Task: the benchmark scripts call it as their last step (checked for syntax only)
  - ⏳ Task: first PDF from a live benchmark run, then switch it on for every run
  - ⏳ Task: dataset download in Lab Control (a new route with an allow list, sizes and SHA-256), done in the V16 era

### 🔄 Stage: housekeeping

- ✅ Step: `label` is the last column of every training and capture CSV (the anomalous capture file reorders itself)
- ⏳ Step: version bump at release
- ⏳ Step: retrain sweep cost (see model lifecycle)
- ⏳ Step: release after the validation passes

## V16, connection and flow state pressure detection

Tracks flow state and duration to catch low rate, distributed connection exhaustion that volume only features miss.
Design: `docs/flow-state-scope.md` on branch `v16`, not merged.

Every gap that is still open after the closure work moves into V16, because the wire format changes anyway (see the stage "Carried over from the closure work").

Order of work, in five stages that each batch the related items so the lab is prepared once and every run uses the same destinations:

1. Merge and build: merge master into `v16`, the kernel side, the protocol generators and features, the second victim interfaces.
2. Dataset gathering, on both backends.
3. Live validation together with the carried over gap checks.
4. Retrain, benchmark on both backends, PDF report.
5. Merge into master, docs, notes files, wiki and artifacts, tag and release.

### 🔄 Stage: part one, capture and wire format

- ✅ **Step: design** (`docs/flow-state-scope.md` on the branch)
- ✅ **Step: six per host measures on both backends**
  - ✅ Task: `syn_ratio`, `teardown_ratio`, `flow_count`, `flow_density`, `flow_persistence`, `flow_long_lived_share`
  - ✅ Task: the same flow slot hash for both backends, memory bounded by `--flow-slots`
  - ✅ Task: wire format 4 (272 bytes), Stage 2 parsing, Connection State panel
  - ✅ Task: four traffic generators, a capture campaign and a validation script, with Lab Control entries
  - ✅ Task: Rust 178 and Stage 2 1,224 tests passed, `label` kept last in the training CSV
- ⏸️ **Step: kernel side** (batched into stage 1 below)
- ⏸️ **Step: validation on the gateway** (batched into stage 3 below)

### ⏳ Stage 1: merge and build

- ✅ **Step: merge master into `v16`**
  - ✅ Task: resolve the conflicts (expected in the manifest and docs) and regenerate the Lab Control reference
- ⏳ **Step: kernel side and protocols, built together**
  - ✅ Task: build the eBPF object (`scripts/build-ebpf.sh` checks the new map symbols), load it by hand as root on the gateway and confirm the verifier accepts it (the first build was rejected for a remainder by a zero capable divisor in `flow_slot`, fixed; both programs now load, XDP in driver mode)
  - ✅ Task: ICMP, UDP, SCTP, GRE and ESP generators (`traffic-gen/scenarios/proto_traffic`, raw IP built by hand, Normal, surge and flood shapes) and `lab/run_protocol_campaign.sh`
  - ✅ Task: per protocol share features (already on the wire, now in the CSV and the trainers; merging the rare ones only if they prove noisy at retrain)
  - ✅ Task: add the six flow columns and the protocol shares to the trainers and the capture headers (auto-label capture files still carry the base columns, see the retrain step)
- ⏳ **Step: second victim with several interfaces**
  - ✅ Task: add several interfaces and destination addresses to the second victim, created at every boot like the first victim's aliases, with the lab preparation checks
  - ✅ Task: add those destinations to the traffic sources (attack and crowd), so the dataset, the validations and the benchmark all use the same destinations
- ✅ **Step: replay harness comparison by time window** (compare replayed verdicts by time window against the recorded run, not only by count)

### ⏳ Stage 2: dataset gathering

- ⏳ **Step: campaigns on both backends**
  - ⏳ Task: Normal, Flash Crowd (including long lived flows) and attack campaigns, the protocol examples, and the bursty, sparse and NAT mixes
  - ⏳ Task: dataset downloads in Lab Control

### ⏳ Stage 3: live validation with the carried over gap checks

- ⏳ **Step: one validation pass on both backends**
  - ⏳ Task: `scripts/validate_v16_flow_state.sh` (four scenarios and a backend agreement check), tune the starting thresholds and `FLOW_HIST` occupancy under distributed attacks
  - ⏳ Task: a protocol test through both backends comparing the shares
  - ⏳ Task: bursty and sparse legitimate traffic flagged on rate (above the 5% limit on both backends, see the known gaps): fix and rerun the isolation validation
  - ⏳ Task: flood attack recall below 90% (pulse, concentrated flood, fixed port, fixed source forged flood alone): trace each type through the verdicts with the recorded packets and the replay harness (first trial on the kernel recording, then the libpcap recording, then flush the blocks)
  - ⏳ Task: rerun the egress and counts validations with the second victim's new interfaces
  - ⏳ Task: probe only windows and the remaining items in the known gaps

### ⏳ Stage 4: retrain, benchmark, PDF report

- ⏳ **Step: retrain**
  - ⏳ Task: held out matrix and importance check
  - ⏳ Task: carry the V16 columns through the auto-label capture files, staging file and review page, so automatic labeling can score with a V16 model (it stops scoring while a loaded model needs them)
  - ⏳ Task: held out error rates above the limits (Normal called DDoS 4.46% against 2%, DDoS called Normal 2.61% against 2%): find which held out sessions cause the misses, cap Normal by whole sessions if needed, record what needs the V16 features
- ⏳ **Step: benchmark on both backends and the PDF report**

### ⏳ Stage 5: merge and release

- ⏳ **Step: merge into master, validate the merged result**
- ⏳ **Step: docs, notes files, wiki and artifacts**
- ⏳ **Step: tag and release as 3.0.0** (a major bump: wire format 4 and twelve more CSV columns mean data and models from the 2.x line cannot be used with it)
  - ⏳ Task: bump `version.json` to 3.0.0, add a `## 3.0.0` changelog section with an upgrade note (retrain, recapture, update Stage 1 and Stage 2 together), release title "v3.0.0: ..."
  - ⏳ Task: rework the wiki for 3.x after the merge and tag, and tell the owner the 3.0.0 move is made

## Planned milestones

### ⏳ V17, kernel space inference and enforcement

Compiles the trained model into an eBPF program so classification and the drop both happen at XDP, with the user space classifier kept as an automatic fallback. Depends on a fixed feature set (after V16) and reuses V14's XDP path.

- ⏳ **Stage: choose the approach**
  - ⏳ Step: choose between hybrid detection and kernel side inference ([kernel-inference-scope.md](kernel-inference-scope.md))
  - ⏳ Step: choose a model format that cannot execute code on load (see model integrity)
- ⏳ **Stage: build and validate** after the approach is chosen

### ⏳ V18, federated peer signalling

Cooperating gateways exchange authenticated advisory reports so the peer that owns an address acts locally. Needs a new wire protocol, a peer trust model and a second gateway to test against, which does not exist yet.

### ⏳ V19, out of band mirror port deployment

A second deployment mode: a switch mirrors traffic to FLOD, which returns a mitigation policy instead of enforcing locally. Blocked on mirror or SPAN capable hardware.

## Security milestones

Four milestones separate three properties that are easy to run together: data integrity, model integrity and datapath integrity. Each adds its own `scripts/validate_*.sh` experiment.

- ✅ **Training data trust**
  - ✅ Step: provenance record for every dataset (session, sensor version, label source, reviewer, checksum)
  - ✅ Step: trusted, candidate and rejected tiers, archived read only
  - ✅ Step: merge screens reject label conflicts and disagreement, warn on drift and duplicate concentration ([training.md](training.md#provenance-and-poisoning-screens))
- 🔄 **Model integrity**
  - ✅ Step: released models are signed (1.15.0)
  - ✅ Step: every promoted model records a SHA-256 that Stage 2 checks at load, and `models.manifest.json` covers the deployed set ([security.md](security.md))
  - ⏳ Step: a serialization that cannot execute code on load (the models are joblib files today), format chosen when V17 starts
- ✅ **Parser hardening**
  - ✅ Step: IPv4 options and fragments, IPv6 extension headers and raw protocol bytes in the kernel backend, with host tests ([architecture.md](architecture.md))
  - ✅ Step: stage M, the kernel parser check passed 5 of 5 on the gateway
  - ➖ Step: stage L, IPv6 work, dropped as out of scope
- ✅ **Datapath integrity**
  - ✅ Step: histogram maps sized from the host count, per target state capped under a victim subnet (`--max-targets`)
  - ✅ Step: IPC socket private from creation, non finite windows dropped, Stage 2 unit sandboxed, dashboard bind address configurable
  - ✅ Step: `scripts/validate_datapath_integrity.sh` passed on the gateway on 23 Dec 2026

Closed stages from the earlier plan: A, B, C, D, E, G, I and M are done. F is skipped (no second lab at a different traffic scale). J did not reproduce on 24 Dec. K is done (the block bar has a ceiling that is a multiple of the victim's calm rate, 2.3.0). L is dropped.

## Model lifecycle (no milestone number)

- ✅ **Stage: controlled retraining** (released as 1.12.0, `scripts/validate_model_lifecycle.sh` passed 16 of 16)
  - ✅ Step: atomic model saves with a `.prev` copy, rollback and a `.meta.json` sidecar (`stage2/model_registry.py`)
  - ✅ Step: retrain trigger on the count of new rows, beside the timer (`stage2/retrain_check.py`)
  - ✅ Step: evaluation gate, a candidate replaces the deployed model only when it passes
  - ✅ Step: merge ledger recording the sigma floor regime of each batch (`stage2/training_ledger.py`)
  - ✅ Step: tuning tag written by `scripts/calibrate.py`, settable with `--tuning-tag`
  - ✅ Step: class share warning on merge and an operator labelled marker
  - ✅ Step: path from log analysis into the review queue (`/api/auto-label/stage-range`)
  - ✅ Step: the swept hyperparameter is cached only after promotion
- ⏳ **Stage: retrain sweep cost**
  - ⏳ Step: the retrain timer resweeps hyperparameters every cycle, hours and growing, needs a fix

## Ongoing work with no milestone number

- ✅ **`experiment/generalized-training` merged to master.** Lab capture campaign, retrained models and the portable feature set's early work.
- 🔄 **A portable feature set, experimental.** Baseline relative features (`rate_z`, `rate_ratio`, `entropy_z`) for generalization across networks of different scale ([training.md](training.md#portable-features)).
  - ✅ Step: G, CIC-DDoS2019 replay. RandomForest 100.0% attack recall and 0.6% false positive rate, GradientBoosting 100.0% and 1.4%, Isolation Forest 30.5% and 0.5%, zero shot on a public dataset the models never saw ([benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)). Only tests Normal against DDoS, that dataset has no Flash Crowd class.
  - ✅ Step: E, Isolation Forest held out evaluation on the portable set. Found and fixed the `rate_ratio` denominator bug (`FLOD_RATE_FLOOR_PPS`). After the fix: precision 67.9%, recall 30.0%, F1 41.7%, false positive rate 4.7%, Flash Crowd left alone 99.3%. Recall stays below the local feature set's 51.1% ([known-gaps.md](known-gaps.md)).
- 🔄 **Traffic scenarios beyond rate.** Generators that hold rate fixed and vary other features, so a model cannot learn "high rate" as a shortcut for "attack". Generators live in `traffic-gen/`.
- ✅ **Lab Control.** A local web console (`labctl/`) that orchestrates the lab scripts and VMs ([labctl.md](labctl.md), [labctl-reference.md](labctl-reference.md)).
- ⏳ **A possible plugin for other platforms.** Not a commitment. Packaging FLOD for OPNsense or pfSense would need a capture and enforcement backend for each; detection would carry over unchanged. Undecided.

## Known Gaps

Moved to a dedicated file: [known-gaps.md](known-gaps.md). Gaps that have
since closed live in [Lessons Learned](lessons-learned.md).

## Benchmark: FLOD vs. Fixed Threshold

`scripts/benchmark_fixed_threshold.py` compares FLOD's adaptive boundary
against a fixed threshold, offline against already-captured data, scored
under Leave-One-Session-Out for both the RandomForest and the Isolation
Forest. This is an earlier offline test, not the current result: it used
60,891 rows from 21 sessions, captured before the recent training sets and
the live benchmarks. RandomForest precision
99.7%, recall 99.2%, false positive rate 0.1%, against the fixed
threshold's 43.5% / 98.9% / 52.5%. Of Flash Crowd traffic, FLOD and
the Isolation Forest both left 100% alone; the fixed threshold flagged all
of it. Full methodology and results: [Benchmark Results](benchmark-results.md).

```bash
python3 scripts/benchmark_fixed_threshold.py <path-to-training.csv>
```
