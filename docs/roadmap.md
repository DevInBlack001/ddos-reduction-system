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

## Done

- **V1, initial pipeline.** Feature extraction and the first dashboard.
- **V2, adaptive baselines.** Entropy guided thresholds, cluster rate
  limiting, and baseline poisoning defences.
- **V3, multi target scaling.** Several protected hosts tracked concurrently
  on one ingress interface, each with its own baseline.
- **V4, baseline persistence.** Baselines saved and restored across
  restarts.
- **V5, egress processing.** A second capture thread on egress, making drop
  effectiveness a measurement rather than an inference. NAT safe
  enforcement: shared addresses are throttled, never hard blocked.
- **V6, XDP and eBPF acceleration (1.0.0).** Packet counting moved into the
  driver path (`--capture-mode kernel`), alongside the original libpcap
  backend. Detection stays in user space. `scripts/calibrate.py` derives
  tuning from measured traffic instead of hand-read logs.
- **V7, evasion resistant features and a second model (1.2.0).** Source
  port entropy, TTL variance, and TCP fingerprint diversity, value-keyed
  histograms invariant under source address forgery. A second model, an
  unsupervised Isolation Forest, runs alongside the RandomForest and
  surfaces an `Anomalous` state. See [detection.md](detection.md) and
  [training.md](training.md#the-isolation-forest).
- **V8, confidence gated automatic labeling (1.3.0-1.6.1).** Passively
  captured traffic is auto-labeled after a configurable delay once a
  RandomForest and a second, structurally different model agree and clear
  a confidence threshold; anything ambiguous still goes to a human-reviewed
  queue. See [training.md](training.md#confidence-gated-automatic-labeling).
- **V9, relative sigma floors (1.7.0).** The rate sigma floor scales
  against each target's own mean, backstopped by an absolute floor during
  warm-up.
- **V10, operator playbooks, incident reporting, web redesign (1.8.0).**
  Playbooks sequence staged responses on a trigger; incident reports gained
  a timeline and per-source breakdown; the whole web interface was
  redesigned; Telegram and webhook alerting added. See
  [playbooks.md](playbooks.md).
- **V11, dual time scale adaptive baseline.** A second Welford accumulator
  per target at a longer decay constant, so a sustained gap between a fast
  and a slow reading of the same rate/entropy signal becomes a candidate
  for actual traffic drift, separate from an attack-shaped spike. The slow
  accumulator updates every window unconditionally, including while the
  fast one is frozen; a sustained narrow gap between the two now accepts a
  frozen baseline sooner than the existing freeze-escape cap alone would.
  See `docs/detection.md`'s "V11" section. Validated on the gateway VM with
  `traffic-gen/scenarios/poison_ramp` against a warmed-up target, under
  test-only tuning (`--slow-welford-max-n 60 --drift-confirm-windows 20
  --drift-gap-tolerance 0.25`) sized to confirm within the test's own
  runtime rather than the real defaults' much longer windows: a ramp to
  200+ pps against a ~13 pps baseline stayed frozen for the whole run and
  never triggered the drift path, while a separate, much smaller deviation
  on another protected host (ordinary variance, a few pps over its own
  boundary) converged and was accepted as drift within 20 windows. The two
  cases behaved exactly as designed. Live validation is scripted and
  reproducible: see `scripts/validate_v11_drift.sh`.
- **`experiment/generalized-training` merged to master.** Lab capture
  campaign, retrained models, and the portable feature set's early work
  landed on `master`. Both test suites green on the gateway at merge time.
- **G, CIC-DDoS2019 replay.** All three portable models, trained only
  on this project's own lab traffic, scored zero-shot against replayed
  CIC-DDoS2019 attack and benign traffic, on a public dataset and
  network the models never saw during training: RandomForest 100.0%
  attack recall / 0.6% false positive rate, GradientBoosting 100.0% /
  1.4%, Isolation Forest 30.5% / 0.5%. The false positive figures are
  new: an earlier pass only replayed attack traffic, so there was no
  external false-positive measurement at all. See
  [benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)
  for the full result, exclusion accounting, and
  [lab/cic_replay/README.md](../lab/cic_replay/README.md) for the
  procedure. Only tests Normal-vs-DDoS recall; CIC-DDoS2019
  has no Flash Crowd class.
- **E, Isolation Forest LOSO evaluation, portable set.** Held to the
  same Leave-One-Session-Out standard the RandomForest already has,
  under `FLOD_FEATURE_SET=portable`. Found and fixed a real bug along
  the way: `rate_ratio` had no floor on its denominator, exploding into
  the millions on rows where `mean_r` was near zero, regardless of
  label; fixed with `FLOD_RATE_FLOOR_PPS` in
  `stage2/portable_features.py`. After the fix: precision 67.9%,
  recall 30.0%, F1 41.7%, false positive rate 4.7%, Flash Crowd
  correctly left alone 99.3%, up from 65.6%/29.5%/40.7%/5.2%/98.3%
  before it. Recall still stays far below the local feature set's
  51.1% on the same evaluation; see
  [known-gaps.md](known-gaps.md) for what that remaining gap does and
  does not establish. Full numbers in
  [benchmark-results.md](benchmark-results.md#isolation-forest-portable-feature-set-leave-one-session-out).

- **V13, attacker-resistant source counting.** Sources are counted exactly
  up to `--max-sources`; past that a Count-Min Sketch plus a heavy hitter set
  summarise them, so a randomized-source flood degrades gracefully instead of
  hitting a hard capacity wall. Built on both backends (eBPF maps `SKETCH`,
  `HEAVY`, `SOURCE_TAIL`, `TAIL_BY_VICTIM`; `stage1/src/sketch.rs` for libpcap).
  A full source table is no longer read as V12 loss. See
  [architecture.md](architecture.md) and
  [detection.md](detection.md#source-counting-under-a-wide-flood). Validated live
  on the gateway on 27 Dec 2026 (`scripts/validate_v13_sketch.sh`, 8 of 8, and a
  full kernel and libpcap benchmark) and released in 2.5.0.
- **Aggregate mitigation for forged source floods.** A per host victim limit
  (`victim_limit_*`) caps a protected host after three DDoS windows with no source
  blocked, and the per source block bar follows a calm source rate as well as the
  calm host rate (`block_rate_source_multiplier`), so a paced attack source is
  blocked. Validated live on 27 Dec 2026: the limit was in place within 2 seconds of a
  forged flood, dropped 982,134 packets and cut forwarded traffic by 92%, and a
  paced attack had 33 sources blocked where the earlier gap drew none.
  Released in 2.5.0.
- **Single TTL forged flood detection, heat map and correlation view.** The models
  were retrained with 12 more forged source sessions (one TTL and window, and a
  second attack tool); a source by protected host heat map is on the Traffic page and
  a feature correlation view on the Auto Label page; the DDoS trim drops the most
  redundant sessions first, previews and backs up. The single TTL flood drew a verdict
  on 99.1% (kernel) and 73.3% (libpcap) of flagged windows alone, up from 33.6% and
  7.0%, one run per backend. Released in 2.6.0.
- **Lab Control.** A local web console (`labctl/`) that orchestrates the lab
  scripts and VMs. See [labctl.md](labctl.md).

## In progress

Everything currently open, laid out as numbered stages: priority,
difficulty, and what each stage needs before it can start. A stage with an
open dependency is blocked until that dependency's row is done.

| # | Stage | What it delivers | Priority | Difficulty | Needs |
|-|-|-|-|-|-|
| V15 | Multi interface aggregation | Released as 2.8.0, per interface baselines in 2.8.1, see below | - | - | - |

Closed stages: A, B, C, D, E, G, I and M are done. F is skipped (no second lab at a
different traffic scale). J did not reproduce on 24 Dec (the `attacker` phase drew
1,223 to 1,856 verdicts in all three runs). K is done: the block bar has a
ceiling that is a multiple of the victim's calm rate (2.3.0). L is dropped by the
owner, who put IPv6 work out of scope. I is done: the TTL Flash Crowd phase ran three times on each backend on 27 Dec 2026 and drew 0 to 1 DDoS verdicts. M is done: the kernel parser check passed 5 of 5 on the gateway, and the libpcap parser has host tests for options, both fragment cases and a short header length (the libpcap backend has no port map to read live).

Nothing is open. Every known gap in [known-gaps.md](known-gaps.md) that no milestone owns is accepted
or needs hardware the lab does not have; the gaps tied to a milestone (V16) wait for it.

## Planned

V12 through V17 below are ordered by difficulty, easiest first; the number
is a build-order estimate. V18 and V19 sit
last because neither has a path to
validate against yet: V18 needs a second gateway to test federation with,
V19 needs mirror/SPAN-capable hardware.

Four security milestones come first, in this order, except where noted. They separate three properties that are easy to run together: data
integrity (can someone modify the datasets without detection), model integrity
(can a compromised model reach enforcement), and datapath integrity (can
someone manipulate, bypass or disrupt the XDP enforcement). A checksum covers
only the first, and a poisoned dataset still has a valid checksum when the
poisoning happens before the hash. Each milestone adds its own
`scripts/validate_*.sh` adversarial experiment with a measurable outcome.

- **Training data trust.** A provenance record for every dataset (session,
  sensor version, label source, reviewer, checksum), the raw captures kept
  unchanged, and trusted, candidate and rejected tiers so an automatically
  labelled sample never becomes trusted because two models agree. Then
  statistical screens for poisoning: distribution drift, label consistency,
  class balance and unusual concentrations of near identical samples.
  Built on the merge ledger and the staged capture files: the ledger records
  a batch checksum, sensor version, label source and reviewer, the merge screens
  reject label conflicts and label disagreement and warn on distribution drift
  and duplicate concentration, and every batch is archived read only in the
  trusted or rejected tier (see
  [training.md](training.md#provenance-and-poisoning-screens)). Done.
- **Model integrity.** A signed manifest for published and deployed models,
  verified at load, and research into a serialization that cannot execute code
  on load (the models are joblib files today). Builds on the `models-*` release
  assets and the promotion gate. Started: released models are signed (1.15.0),
  and every promoted model records a SHA-256 that Stage 2 checks at load (see
  [security.md](security.md)), and a `models.manifest.json` covers the
  deployed set, checked at load and by `verify_models.sh --manifest`. Still to
  build: a format that cannot execute code on load.
- **Parser hardening.** Safe handling of IPv4 fragments, IPv6 extension
  headers and unsupported packets in both capture backends, with malformed
  header tests. Touches the same capture code as V13 and V16. Built: IPv4
  options and fragments, IPv6 extension headers and raw protocol bytes in the
  kernel backend, with host tests for the offset rules and the pcap parser (see
  [architecture.md](architecture.md)). The eBPF change is compiled and loaded on
  the gateway before release, since this repository's CI has no eBPF toolchain.
  The remaining work is stages L and M in the table above.
- **Datapath integrity.** Access control on the BPF maps and pinned objects,
  restrictions on who can load or attach programs, validation of user space
  updates to enforcement maps, and logging of every enforcement change. Placed
  just before V14, because V14's XDP block path makes that map enforcement
  critical, and V17 raises the stakes again. Stage 1 pins no maps, so they are
  reachable only by the sensor process and holders of `CAP_BPF`. Built on the
  `security-datapath-integrity` branch: the V7 histogram maps are sized from
  the host count, per target state is capped under a victim subnet
  (`--max-targets`), the IPC socket is created private from the start, windows
  with a non finite value are dropped, the Stage 2 unit is sandboxed, and the
  dashboard bind address is configurable (`FLOD_BIND_HOST`).
  `scripts/validate_datapath_integrity.sh` passed on the gateway on 23 Dec
  2026, and an error in one window no longer ends the Stage 2 connection.

- **V12, loss-aware rate and entropy correction.** Measures receive-path
  packet loss (free from libpcap's `pcap_stats()`, a small new per-CPU
  counter for the kernel backend) and uses it to down-weight lossy windows
  and correct the measured rate upward. Built: the libpcap backend reads
  `pcap_stats()`, the kernel backend measures the share of packets missing from
  its source histogram, the rate is scaled up (`--loss-max-correction`), and a
  window over `--loss-quarantine-ratio` skips the entropy check and the baseline
  update. The loss ratio is on the wire (version 3) and the dashboard. See
  [detection.md](detection.md#receive-path-loss). Validated live on the gateway
  on 24 Dec 2026 (`scripts/validate_v12_loss.sh`, 8 of 8) and released in 2.2.0.
- **V14, firewall backend abstraction.** Detects the firewall that actually
  manages the host and enforces through it. Today enforcement is hardwired to
  `ipset` plus `iptables`. Backends planned, in the order they are built:
  `nftables` (native sets with timeouts), `iptables` with `ipset` (the current
  path, kept), `iptables-nft` (the compatibility layer, detected so the right
  tool is called), `firewalld` (rich rules and its own ipsets), `ufw` (a front
  end for iptables or nftables) and an XDP block path as a conditional extra
  when the kernel capture backend is active. Others to consider after these:
  Shorewall, CSF/APF and Cilium or other eBPF dataplanes. `pf` and `ipfw` are
  BSD only and out of scope. Two constraints shape the design. First, a
  front end such as `ufw` or `firewalld` rewrites or reloads its own ruleset
  and can drop rules added behind its back, so FLOD hooks in through the
  front end's own supported mechanism, or through a separate table or chain it
  does not manage, and re-checks the hook after a reload. Second, detection
  reports what it found and what it chose, and a host with several active
  managers needs an explicit operator choice rather than a guess. Each
  backend gets a validation script on the gateway. Built on branch `v14`: all
  six backends and the XDP block map, the selection harness (`auto`, `all`,
  `ask`, a list), the dashboard card and CLI. Each backend passed its live self
  test on the gateway on 27 Dec 2026, and
  `scripts/validate_firewall_backends.sh` compares them under the same flood
  (six setups passed on 27 and 28 Dec 2026). Released in 2.7.0.
- **V15, multi interface aggregation.** Captures several ingress interfaces
  at once and merges them into one window per protected host, with each
  interface keeping its own reading beside the merged one. Built on branch
  `v15` in three releases. Release 1: capture on several ingress and egress
  interfaces on both backends, the per interface report on the wire
  (`docs/ipc.md`), the Interfaces page and `scripts/validate_v15_interfaces.sh`,
  against a third lab network (`lab3`). Release 2: per interface anomaly flags
  as an early warning. Release 3: several egress interfaces measured
  separately, on a second victim network (`lab4`, checked by
  `scripts/validate_v15_egress.sh`). Releases 1 and 3 are built and deployed to
  the gateway and validated (`scripts/validate_v15_interfaces.sh`,
  `scripts/validate_v15_egress.sh` and `scripts/validate_v15_counts.sh`), and the
  full benchmark of 28 Dec ran on two ingress and two egress interfaces on both
  backends. The interface history, the full operations report and per interface loss
  from the NIC counters are in. Released in 2.8.0 with Releases 1 and 3. Release 2
  (per interface baselines and anomaly flags) shipped in 2.8.1 after the
  cross-interface isolation run showed merged detection holds but could not say
  which interface carried an attack.
- **Benchmark coverage mode, released as 2.9.0.** Extends
  `scripts/benchmark_live.sh` so one session covers every scenario the capture
  campaigns generate (the spoof modes, TTL diverse crowds, wide crowd surges, mixed
  Normal plus Flash Crowd and the attack variants), each as its own short phase
  on both capture backends, with the benchmark's own measurements: verdicts,
  enforcement, latency, loss and client availability, plus the interfaces that ran
  above their own normal. The campaigns keep their job of
  capturing labelled training data.
- **V16, connection and flow state pressure detection.** Tracks flow state
  and duration to catch low-rate, distributed connection/flow exhaustion
  that volume-only features miss. Two parts: capture backend and wire
  format changes, then new traffic generators and retraining. Part one is built
  (flow slot tables on both backends, six new wire fields, wire version 4, Stage 2
  parsing, training columns, generators and a validation script; design in
  [flow-state-scope.md](flow-state-scope.md)). Validation in the simulated lab
  environment is pending, and part two (capture, retraining and enabling the models
  on the new features) is not started.
  First experiment for V16: a cross-interface attack-isolation test. Attack one
  ingress interface while legitimate traffic runs on another, then reverse the
  arrangement. Measure detection recall, false positives, time to first verdict,
  enforcement and client availability, to learn whether merged detection holds
  when the interfaces carry very different traffic.
- **V17, kernel space inference and enforcement.** Compiles the trained
  model into an eBPF program so classification and the drop both happen at
  XDP, with the user space classifier kept as an automatic fallback.
  Placed after V16 since it depends on a fixed feature set and reuses
  V14's XDP path. Design only, not started. The two ways to build it (hybrid
  detection and kernel side inference), what each needs and the evidence that
  would close it are in [kernel-inference-scope.md](kernel-inference-scope.md).
- **V18, federated peer signalling.** Cooperating gateways exchange
  authenticated advisory reports so the peer that owns an address acts
  locally instead of the receiving gateway blackholing it. Needs a new
  wire protocol and a peer trust model, and needs a second gateway to
  test federation against, which does not exist yet. Not started.
- **Model lifecycle.** No milestone number. Splits model
  improvement from log analysis and gives retraining a controlled path. Built
  in stages:
  1. Atomic model saves with a `.prev` copy, rollback, and a `.meta.json`
     sidecar (`stage2/model_registry.py`). Done.
  2. A retrain trigger on the count of new rows, alongside the timer
     (`stage2/retrain_check.py`). Done.
  3. An evaluation gate: a candidate replaces the deployed model only when it
     passes. The RandomForest and the second model are gated on session held
     out accuracy, the Isolation Forest on its benign and DDoS outlier rates.
     The first model on a fresh install is always accepted. Done.
  4. A merge ledger recording the sigma floor regime of each batch, with a
     warning when a batch differs from the existing set
     (`stage2/training_ledger.py`). Done.
  5. A tuning tag written by `scripts/calibrate.py` and settable with
     `install.sh` and `update.sh --tuning-tag`, with a merge warning when it
     changes. Done.
  6. A class share warning on merge and an operator labelled marker in the
     ledger. Done. The CSV is not rebalanced at merge, because `train.py`
     already balances classes when it fits.
  7. A path from log analysis into the review queue
     (`/api/auto-label/stage-range`, with a panel on the Auto Label page).
     Done.
  8. The swept hyperparameter is cached only after a candidate is promoted.
     Done.

  The hyperparameter cache was validated for all three scripts in the
  simulated lab environment: a second run reused the cached value and was
  promoted. Released as 1.12.0 and deployed to the sensor VM, where
  `scripts/validate_model_lifecycle.sh` passed 16 of 16 checks.
  No new hardware needed, so it can be built ahead of V12.
- **V19, out-of-band mirror-port deployment.** A second deployment mode:
  a switch mirrors traffic to FLOD, which returns a mitigation policy
  instead of enforcing locally. Blocked on mirror/SPAN-capable hardware to
  validate against.
- **A portable feature set, experimental.** No milestone number yet.
  Baseline-relative features (`rate_z`, `rate_ratio`, `entropy_z`) instead
  of raw rate/entropy, for generalization across networks of different
  scale. In progress on `experiment/generalized-training`. See
  [training.md](training.md#portable-features).
- **Traffic scenarios beyond rate.** Generators that hold rate fixed and
  vary other features, so a model can't learn "high rate" as a shortcut
  for "attack." Ongoing, generators live in `traffic-gen/`.
- **A possible future as a plugin for other platforms.** No milestone
  number, not a commitment. Packaging FLOD for firewall platforms such as
  OPNsense or pfSense would need a capture and enforcement backend for
  each (both are FreeBSD/pf based); detection would carry over unchanged.
  Undecided.

## Known Gaps

Moved to a dedicated file: [known-gaps.md](known-gaps.md). Gaps that have
since closed live in [Lessons Learned](lessons-learned.md).

## Benchmark: FLOD vs. Fixed Threshold

`scripts/benchmark_fixed_threshold.py` compares FLOD's adaptive boundary
against a fixed threshold, offline against already-captured data, scored
under Leave-One-Session-Out for both the RandomForest and the Isolation
Forest. Latest run (60,891 rows, 21 sessions): RandomForest precision
99.7%, recall 99.2%, false positive rate 0.1%, against the fixed
threshold's 43.5% / 98.9% / 52.5%. Of real Flash Crowd traffic, FLOD and
the Isolation Forest both left 100% alone; the fixed threshold flagged all
of it. Full methodology and results: [Benchmark Results](benchmark-results.md).

```bash
python3 scripts/benchmark_fixed_threshold.py <path-to-training.csv>
```
