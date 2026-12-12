# Roadmap

Milestones are numbered V1 upward. Release tags do not match those numbers:
V1 through V5 shipped as 0.1 through 0.5, with patches up to 0.5.5 closing the
0.x line. V6 ships as 1.0.0, because it changes the architecture rather than
adding to it.

Each milestone is developed on its own branch and merged into master once it
works, and the tag follows the merge.

## Completed

**V1, initial pipeline.** Feature extraction and the first dashboard.

**V2, adaptive baselines.** Entropy guided thresholds, cluster rate limiting,
and the baseline poisoning defences.

**V3, multi target scaling.** Several protected hosts tracked concurrently on
one ingress interface, each with its own baseline.

**V4, baseline persistence.** Baselines saved and restored across restarts, so
a restart during an attack cannot build "normal" out of attack traffic.

**V5, egress processing.** A second capture thread on the egress interface,
making drop effectiveness a measurement rather than an inference. Also NAT safe
enforcement: addresses marked as shared are throttled but never hard blocked.

**V6, XDP and eBPF acceleration.** Packet counting moved into the driver path
using Aya, so it happens before the kernel builds a socket buffer per packet.
Selected with `--capture-mode kernel`, alongside the original libpcap backend.

The one structural break in the roadmap. Counters live in kernel maps that user
space drains once per window, instead of a packet at a time crossing a channel.
Everything else on this list is additive by comparison.

Detection did not move. There is no floating point in BPF, so entropy, the
rate, and every boundary stay in user space exactly where they were.

Tuning became measurable in the same milestone. `scripts/calibrate.py` derives
the sigma floors from the sensor's own window log rather than leaving an
operator to read journal excerpts by hand, and every value it can set is a
flag with a documented default rather than a constant.

**V7, evasion resistant features and a second model.** Shipped as
`1.2.0`. Two parts.

Part one adds source port entropy, TTL variance, and TCP fingerprint
diversity as features. Those three are invariant under source address
forgery, which is what makes them the answer to both randomized source
spoofing and large NAT crowds reading as single source floods. See
[detection.md](detection.md) for why the pre-V7 feature set cannot see
either.

Computed from new per window histograms keyed by the field value itself, port
number, TTL, fingerprint bucket, not by source address. `SOURCES` is capped
because address space is effectively unbounded for an attacker to spread
across; port and TTL space are not (16 and 8 bit fields), so a value keyed
histogram has a fixed ceiling regardless of how many addresses or packets a
flood uses. Extending `SOURCES` itself instead would inherit its fillability
problem at exactly the moment a randomized source flood makes it matter most.

Part two adds a second model rather than a voting layer over several: an
Isolation Forest, unsupervised, trained on the same feature set with the
label column unused, running alongside the existing
RandomForest rather than replacing or gating it. It answers a different
question than the RandomForest does, not what class a window looks like but
whether it looks like anything the training data contained at all, which is
what closes the gap a supervised model cannot: an attack shaped differently
from anything captured has no guaranteed reason to trip a classifier trained
only on what it was shown. Surfaced as a distinct `Anomalous` state; it does
not drive enforcement in this milestone. See
[enforcement.md](enforcement.md#classification) and
[training.md](training.md#the-isolation-forest).

Verified against a 35,442 row, 12 session capture from the simulated lab environment: RandomForest LOSO
accuracy 0.989, DDoS precision 0.97 and recall 0.98. The eBPF side has since
loaded and run on the lab gateway: the verifier accepted both programs, all
seven maps bound, and the kernel and libpcap backends agreed within 1.1% on
entropy and 4 to 6% on ingress packet counts. The non-technical explainer is
written, [docs/explainer.md](explainer.md). Dashboard visibility for the
three raw features is also done.

A retrain against jittered traffic generators, rather than the scripted,
mechanically regular timing the original 35,442 row capture used, is
done: 25,449 new rows across nine fresh sessions, merged with the
original capture into a 60,891 row, 21 session dataset, `sigma_r`
variation confirmed across every label, RandomForest LOSO accuracy
0.997 on the full merged set. See
[Benchmark](#benchmark-flod-vs-fixed-threshold) below for what that
recapture made possible.

**V8, confidence gated automatic labeling.** Passively collected network
logs, including Isolation Forest output and traffic captured before any
model has been trained on this deployment, are labeled automatically after
a configurable delay (hours to weeks, an operator setting rather than a
constant, per this project's own tuning convention) instead of requiring an
admin to label everything by hand. A human labeling a large volume of
traffic by hand is slow and error prone, but labeling all of it
automatically is not a safe substitute either.

Only windows a local model reads as confidently one class or another, far
from any decision boundary, are auto-labeled and folded into training data.
Anything ambiguous still lands in the existing human reviewed
`anomalous_capture.csv` queue rather than being labeled automatically. This
is a deliberate extension of, not a replacement for, the decision recorded
elsewhere in this project not to feed `Anomalous` windows back into training
automatically: doing that unconditionally reopens the same poisoning path,
shape traffic to sit near the boundary and get mislabeled, that the manual
review step exists to close. Keeping the ambiguous cases gated on a human
keeps that defence intact while removing most of the manual burden for the
large volume of traffic that is not ambiguous.

Self contained inside Stage 2: no new kernel level code and no new protocol,
built directly on models and a review queue that already exist. The easiest
of the milestones that followed V7 for exactly that reason.

Shipped as `1.3.0`. "Confident" turned
out to need a second model rather than a threshold on the RandomForest's own
`predict_proba`: a `RandomForest` re-confirming its own margin on a row it
already has a blind spot for just reproduces that blind spot with new-found
confidence. `stage2/train_second_model.py` trains a
`HistGradientBoostingClassifier` on the same cleaned feature set, a
structurally different learning process (boosting corrects its own trees'
errors sequentially, rather than the RandomForest's bagged, independently
grown trees), and `stage2/auto_label.py` only stages a row once both models
agree on the class and both clear `AUTO_LABEL_CONFIDENCE_THRESHOLD` on it.

The delay is a single configurable setting
(`AUTO_LABEL_DELAY_HOURS`), not adjustable per label class. A second
safeguard sits alongside confidence and delay: both models must have been
trained after the row was captured, so a stale, unretrained model can never
confirm its own blind spot even with a second opinion agreeing. See
[training.md](training.md#confidence-gated-automatic-labeling).

A dedicated security review found and fixed concurrent file access, unbounded
capture growth, and resource contention issues; see [security.md](security.md#process-and-filesystem-isolation)
for the details.

Confirmed in the simulated lab environment. The first unattended run of
`ddos-stage2-auto-label.timer` against captured data auto-labeled
32,597 rows, surfacing two findings. The
freshness safeguard first blocked labeling entirely, correctly: the
deployed RandomForest predated every captured row, so nothing could clear
the "trained after capture" check until `ddos-stage2-retrain.timer` (see
[training.md](training.md#periodic-retraining)) gave it something to
retrain against. Once that ran, 32,595 of the 32,597 labeled rows turned
out to be zero-traffic windows both models agreed on for the wrong reason:
a shared blind spot in the training set. See
[training.md](training.md#degenerate-windows-are-never-auto-labeled) for
the guard this added. The retrain timer itself also only covered the RF
and second model; the Isolation Forest, which depends on neither
safeguard, stayed on the model trained at initial setup until a live
functional test found the consequence directly: benign generated
traffic scored `Anomalous` on effectively every window, fixed by chaining
`train_isolation_forest.py` into the same retrain run.

`scripts/calibrate.py` was also re-run on the lab gateway against a
100-simulated-user load, deriving `--rate-sigma-floor 7.8
--entropy-sigma-floor 0.4944 --entropy-sigma-ceiling 0.9` from actually
observed traffic rather than the shipped defaults. A full seven-phase live
benchmark (`scripts/benchmark_live.sh`, extended this session from four
phases to the full sequence: Normal, Flash Crowd, Attacker, every pairwise
mix, then all three together) then ran against the freshly calibrated,
freshly retrained deployment: zero Stage 1 flags on pure Normal traffic,
0% of Flash Crowd traffic escalated to DDoS, 100% escalation once all
three traffic types combined. Full results:
[Live Benchmark: v1.3.0](benchmark-live-v1.3.0.md).

Shipped as `1.4.0`: a dashboard page for reviewing and merging or
discarding a completed run's staged rows without needing the terminal
(see [training.md](training.md#reviewing-from-the-dashboard)), and
`scripts/benchmark_live.sh` gained a system-health sampler, real CPU
time, memory, and packet throughput for both services over a session,
not only detection outcomes. See [Live Benchmark:
v1.3.0](benchmark-live-v1.3.0.md#system-health-recording-first-run)
for the first run's results.

`1.4.1` made the depth and leaf node sweeps prefer the simplest candidate
within a tolerance of the best accuracy. `1.5.0` added `ddos_capture.csv`, a
third capture file, so automatic labeling can stage DDoS rows. `1.6.0` added
paging to the Auto Label review page, so a staged queue larger than 500 rows
can be reviewed in full. `1.6.1` stopped Stage 2 from waiting on the auto-label
job, limited enforcement to the flows of the host under attack, chose the
Random Forest's tree depth by how often its answers clear the confidence
threshold, and added the live benchmark that compares the kernel and libpcap
capture backends.

**V9, relative sigma floors.** Shipped as `1.7.0`. The rate sigma floor now
scales against each target's own mean (`--rate-sigma-floor-ratio`, mirroring
the existing ceiling ratio), backstopped by the absolute floor for a target
still near zero during warm-up. A startup check now warns if the floor ratio
is not below the ceiling ratio, the same invariant the entropy floor already
enforces. Confirmed live against two hosts of different mean rates: the
floor scaling correctly, the absolute floor backstopping the quieter host,
and the startup warning firing and silencing correctly.

**V10, operator defined playbooks, granular incident reporting, and a
redesigned web interface.** Shipped as `1.8.0`. A playbook starts when a
trigger fires (a tier being reached, a run of consecutive attack-classified
windows, or several protected hosts under attack at once) and runs linear
stages the four automatic enforcement tiers do not do on their own: escalate
a target over time, fire an external alert as a scripted step, generate an
incident report the moment it fires. Defined per deployment, not hardcoded,
through a form builder or a JSON/YAML document that round trip to the same
stored definition. See [docs/playbooks.md](playbooks.md) for the trigger and
stage reference and the API surface.

Incident reports gained a timeline of which stage fired against which source
or host, a per-source breakdown within a single incident, and system
performance for the incident's own time range: packets per second and drops,
Stage 1 and Stage 2 CPU and memory, context switches, the latency breakdown,
and time to first verdict and first block.

The whole web interface was redesigned in the same milestone: three
selectable design families, a new icon, motion where it helps read the
gateway's state, across every page. Two new alert channels shipped
alongside it, Telegram and a generic outgoing webhook, and a training-set
class balance tool (`scripts/trim_ddos_class.py`) caps the DDoS class at the
size of the smaller of Normal and Flash Crowd after an automatic-labeling
merge, dropping whole capture sessions rather than individual rows so
session-boundary detection stays intact.

## Planned

### Open item stages

Everything currently open, not only the versioned milestones below, laid
out as numbered stages: priority, difficulty, and what each stage needs
before it can start. A stage with an open dependency is blocked until
that dependency's row is done; stages with no dependency can run in any
order or in parallel.

| # | Stage | What it delivers | Priority | Difficulty | Needs |
| --- | --- | --- | --- | --- | --- |
| A | Rate boundary ratio defaults | `--rate-sigma-floor-ratio` (0.24) defaults above `--rate-sigma-ceiling-ratio` (0.2), so `raw.max(floor).min(ceiling)` always resolves to the ceiling and the rate boundary cannot adapt regardless of deployment. A compiled-default bug, not a deployment one; fix the defaults in `stage1/src/analysis.rs`, not a tuning file | Core | Easy | Nothing |
| B | Gateway recalibration | The gateway VM's `tuning.env` was derived 2026-09-18, before the interface-naming fix that had Stage 1 crash-looping since the QEMU migration; every window since has been uncaptured. Rerun `scripts/calibrate.py` against real traffic now that Stage 1 is stable | Core | Easy | A, a stable Stage 1 (done 2026-12-07) |
| C | Lab capture campaign | `lab/run_campaign.sh`: 4 Normal, 4 Flash Crowd, 6 DDoS sessions against the real lab VMs, deliberately varying every feature (source spread, TTL, source port, TCP fingerprint, burst shape) rather than only rate and protocol, with two Flash Crowd sessions tuned to sit in the same rate/entropy/dominance range as the DDoS sessions so the classifier can't shortcut on one feature | Core | Medium | A stable Stage 1 |
| D | Dataset merge and retrain | Merge the campaign's `campaign_training.csv` into the canonical training set per `docs/training.md`'s Clean Rule and session-boundary check, then retrain all three models (`train.py`, `train_isolation_forest.py`, `train_second_model.py`) and rerun LOSO | Core | Easy | C |
| E | Isolation Forest LOSO evaluation, portable set | The portable feature set (`FLOD_FEATURE_SET=portable`) has LOSO results for the RandomForest; the Isolation Forest has not been held to the same standard yet | Core | Easy | D |
| F | Second lab baseline at a different traffic scale | One real lab gives one baseline draw per label; generalization needs at least a second, independent one at a different ambient traffic level | Stretch | Easy | D |
| G | CIC-DDoS2019 replay | Replay the dataset's PCAPs (not its CSVs, which carry CICFlowMeter per-flow features, not FLOD's per-window ones) through Stage 1's own pcap backend to produce FLOD-native features, labelled Normal/DDoS only (CIC has no Flash Crowd class) | Stretch | Medium | Nothing (download in progress) |
| H | Merge `experiment/generalized-training` to master | Once C and D pass and both test suites are green on the gateway, merge and tag per this file's own branching rule | Core | Easy | C, D, a clean `scripts/test.sh` run on the gateway |

**C is not actually satisfied yet, found 2026-12-10 via permutation
importance (`docs/training.md#permutation-importance-a-third-output`),
after a full capture campaign and retrain that looked like progress by
impurity importance alone.** C's own stated goal is a classifier that
"can't shortcut on one feature." On sessions the v3 models never trained
on, only the rate family shows real importance; `entropy`,
`proto_ratio`, `ttl_variance`, `fingerprint_diversity`, and
`source_port_entropy` read at or below zero, meaning rate is exactly
the shortcut C exists to close, and it is still open. Cause: the
scenario scripts still let rate and structure move together within a
session (a concentrated flood is both low-entropy and high-rate), so a
tree can answer correctly from rate alone. Before H can proceed, C
needs scenarios that deliberately decouple the two, not just
randomize each session's traffic shape more, which is what this
session's capture campaign actually did. In progress; see `STATUS.md`
for the current step.

E and F both depend on D, and D's dataset is whatever C's campaign
actually captures, so the decoupled scenarios being fixed into C right
now are not just a prerequisite for H; E's Isolation Forest evaluation
and F's second baseline will run against this same, better-balanced
data once they start, not a separate capture.

**Update, 2026-12-12: C's negative-importance failure is resolved; D is
done for all three models; E, F, G, and H remain open.** Three campaign
runs (STATUS.md's 2026-12-10/11 entries) added the decoupled,
structure-focused scenarios C needed, and a separate root-cause fix
(`FLOD_FEATURE_SET=portable`, dropping raw `mean_r`/`mean_h` for
session-relative `rate_z`/`rate_ratio`/`entropy_z`) closed what the
decoupled scenarios alone had not: no structural feature reads negative
importance anymore, on any of the three models, confirmed again today
against the merged v6 dataset (109,899 rows, 771 sessions) with a
stratified session holdout (`permutation_check.py`'s row-count
stratification, added the same day): RF structural sum 0.138, GB 0.164,
both non-trivial and both well clear of zero. Rate still dominates in
absolute terms (RF rate-family sum 0.360, GB 0.339), so this is "can't
shortcut on *only* rate anymore," not "structure matters as much as
rate," which was never C's stated bar. D is also done today: all three
production models (`train.py`'s RandomForest at `max_depth=None`,
`train_second_model.py`'s GB at `max_leaf_nodes=127`, and
`train_isolation_forest.py`'s Isolation Forest at `contamination=0.1`)
were retrained against the merged v6 set, fixed depths rather than a
fresh LOSO sweep per the project owner's instruction, since the depths
were already established across three prior checkpoints on this same
branch. **Still open:** E (the Isolation Forest has its own contamination
sweep from today's run, not yet the LOSO-level scrutiny this stage asks
for), F (no second lab baseline at a different traffic scale has been
captured), G (the CIC-DDoS2019 replay is still just a download), and H
(this merge resolves the branch's divergence from `master`, it is not
the merge *to* `master` H describes, which still needs both test suites
green on the gateway and the project owner's explicit go-ahead).

V11 through V18 below are ordered by difficulty, easiest first, so the
milestone number is a build-order estimate that carries no ranking of
importance. Kernel level work has consistently been the most expensive
part of this project to get right (the eBPF milestone's own "compiled,
passed its own tests, and did nothing" episode, recorded elsewhere in
this project's notes, is the cautionary example), which is why the
firewall backend work below sits behind both the playbook work and the
source counting work despite being smaller in surface area than the
first. V19 is the one exception to this ordering: it sits last not
because it is the hardest, but because it is the only one with no path
to validation right now.

**Update, 2026-12-12: V11 and V12 inserted ahead of the former V11
(source counting, now V13), filling two gaps the project's five stated
objectives named that nothing on this roadmap previously tracked.**
Cross-checking O1 through O5 against this file found O1
(two-tier inference) already covered, as the renumbered `V18`, and O4
(graduated response) already shipped via V10's playbooks and the
existing four enforcement tiers. O2 (baseline-relative features,
validated on held-out sessions) is covered by the open-item stages
above (C through G), not a numbered milestone. O3's capped-mean/capped-
variance half already shipped as an ad hoc bug fix (see the entropy and
rate baseline freeze fixes), but its "dual time scale" half was never
written down anywhere, and O5 (a loss-aware correction to rate and
entropy from receive-path drop counters) had no entry at all. Both are
inserted here, not appended after `V19`, because both read and adjust
the rate/entropy features the classifier trains on, and `V18`'s own
placement note already states its kernel program compiles against a
fixed feature set and depends on no later milestone still changing it;
a feature-affecting addition has to land before that boundary, not
after it. Placed ahead of the former V11 specifically because both are
smaller in scope than every other item below: neither touches a kernel
data structure or an attach hook, V11 needs only a second EWMA state
variable already available inputs can feed, and V12 needs a drop
counter libpcap already exposes via `pcap_stats()` for one backend and
a small per-CPU map addition, the same pattern V7's histograms already
established, for the other.

**V11, dual time scale adaptive baseline.** The guarded baseline update
(capped mean, capped variance, the freeze-escape and outlier-bypass
fixes already shipped) runs a single Welford accumulator per target, one
time scale. A single time scale cannot tell a genuine, sustained shift
in a target's traffic pattern (more users, a new normal) from a
short, attack-shaped distortion riding on top of it, both look like a
change to the same one running mean and variance. A second accumulator
at a different, longer decay constant gives the guard two readings of
the same quantity to compare: a fast one that reacts to what just
happened and a slow one that reacts to what has been true for a while.
A sustained gap between the two, not just a flagged window, is a
candidate signal for genuine drift the existing freeze-escape counter
does not currently use.

Validate the way O3's own research question asks: how far a slow ramp
below the alarm level moves each time scale's mean and variance, and
whether the gap between the two time scales stays small for a genuine
ramp while opening up for an attack-shaped distortion. `docs/training.md`'s
existing generator-timing-regularity scenarios (the slow ramps already
built for the freeze-escape validation) are the starting point, not a
new capture.

**V12, loss-aware rate and entropy correction.** Both the aim statement
and O5 name receive-path packet loss as a condition the gateway must
stay reliable under, but nothing currently measures it on the ingress
side the way V5's egress processing measures `drop_ratio` on the way
out. The pcap backend already has it for free: libpcap's own
`pcap_stats()` call reports packets received by the kernel ring buffer
versus dropped before the capture thread ever saw them,
`timeout_ms: 100` in `capture.rs` is already a comment admitting this
without a counter attached to it. The kernel backend needs a small
addition, a per-CPU drop counter read the same way every other kernel
counter already is, not a new attach hook or a new map keyed in a way
that could be attacker-filled.

The correction itself is in two parts, matching O5's own wording.
First, a window whose receive-path drop share is high gets down-weighted
rather than trusted at face value, the same spirit as the existing
warm-up skip: a window measured through heavy loss is not a converged
reading, just for a different reason. Second, the rate itself is
corrected upward by the measured drop share before it reaches the
classifier, a window that lost half its packets at the capture layer
under-reports its true rate by roughly that much, and an uncorrected
read would make a real flood look smaller than it is exactly when
capture is under the most pressure to drop packets, which is during a
flood. Validate by raising receive-path drops deliberately (a
constrained capture buffer or CPU contention under load) and recording
the direction and size of the resulting change in both rate and
entropy before and after the correction, per O5's own research
question.

**V13, attacker-resistant source counting.** `SOURCES`, the per host,
per source packet count both entropy and `dominant_ip_ratio` are computed
from, is an exact hash map with a fixed capacity. It is not value keyed
the way V7's `PORT_HIST`, `TTL_HIST`, and `FINGERPRINT_HIST` are, because
source address space, unlike a 16 bit port or an 8 bit TTL, is too wide to
enumerate as a fixed table. Once the map is full, `bump()`'s `insert()`
call for a new key fails and is silently discarded
(`stage1-ebpf/src/main.rs`), so packets from any source past the 65,536th
distinct one that window are invisible to both entropy and dominance for
the rest of it. `--max-sources` moves where that line falls; it does not
change what happens at it.

Measured on 2026-08-22 at a peak of 17,962 packets per second sustained
across the flood phase, from roughly 2,200 distinct addresses, `SOURCES`
reached 2,190 of its 65,536 entries and `FLOWS` reached 2,212 of 8,192,
error counter at zero throughout. A randomized source flood forging a
source per packet at the same rate would fill `SOURCES` in under four
seconds and a million in under a minute: the map holds under a real
flood's address count, and degrades once an attacker targets the key
itself, which is the case this milestone closes.

Replace the exact `HashMap` with a Count-Min Sketch: a fixed size counter
array a packet always increments, however many distinct sources have been
seen. No packet goes uncounted, at floods far past what any fixed capacity
could hold. Hash collisions add noise to the frequency estimate instead of
a hard capacity wall, and that noise is bounded by the sketch's width and
settles at a known error rate for a given traffic volume, in contrast to
the current structure, whose degradation has no bound once a flood passes
the cap. A small, fixed size heavy hitter structure (Misra-Gries or
Space-Saving) alongside it gives `dominant_ip_ratio` the same protection,
since it reads from the same counts.

Touches both capture backends, since the pcap backend keeps its own
equivalent per-source count structure in user space, and needs the same
measurement discipline V7's histograms got before being trusted: a real
flood, not just passing tests, before its entropy figures are believed.
Ranked ahead of the firewall backend work below because the kernel change
here is mandatory and bounded, a map type swap with no new attach hook,
where V14's kernel path is conditional (XDP only where driver mode is
already active) and carries attach time verifier and driver risk this one
does not.

**V14, firewall backend abstraction.** Enforcement currently assumes
`iptables` and two `ipset`s unconditionally. Not every deployment runs
`iptables` as its live ruleset, some run `nftables` instead, sometimes with
`iptables` only present as a compatibility shim over it, and detecting
which one is actually managing the host's traffic and using that one,
rather than installing a second, competing ruleset, is the point of this
milestone.

A third candidate sits alongside the other two rather than replacing them:
blocking directly in an XDP program when the kernel capture backend
(`--capture-mode kernel`) is already loaded and running in driver mode,
which drops a packet before the kernel builds a socket buffer for it at
all, strictly cheaper per packet than either `nftables` or `iptables`
since both only see a packet after it has already gone further into the
stack. That gap matters most exactly during the highest packet rate
moment of a flood, which is when the cheapest possible drop path pays off
most. The advantage is conditional, not automatic: driver mode XDP support
is NIC and driver dependent the same way it already is for detection, so
on hardware without it, or when the pcap capture backend is active instead,
XDP is not a candidate at all and the choice is strictly `nftables` versus
`iptables`.

Ranked below V10 and V13 despite a smaller surface area because kernel
level work of any kind, XDP based blocking included, has been the
consistently most expensive category of work in this project to get
right the first time, and here it is unconditional: every deployment
needs an attach time decision among three candidates, where V13's kernel
change is a bounded map swap with no attach hook at all.

**V15, multi interface aggregation.** Traffic statistics aggregated across
several parallel ingress uplinks.

The code itself is likely not the hard part, it would reuse the per CPU
summing pattern already solved for the eBPF maps, but the milestone is
blocked on a topology that does not exist yet: the current deployment uses
its two interfaces as the ingress and egress of a single path, not as
parallel uplinks, so there is nothing to aggregate or verify against until
that changes. Ranked by readiness rather than by code difficulty for that
reason; revisit this position if a multi uplink topology becomes available
sooner than the milestones ranked above it are ready to build.

**V16, federated peer signalling.** Cooperating gateways exchange authenticated
advisory reports, so the peer that owns an address, the only party able to see
individual hosts behind its own NAT, investigates and acts locally instead of
the receiving gateway blackholing a shared address.

Conceptually aligned with IETF DOTS. Requires mutual authentication and a
static peer registry, and applies only within a federation of cooperating
gateways, not to arbitrary sources. The highest complexity and the highest
stakes on this list: a new wire protocol and a cross organization trust
boundary, where a design mistake means one gateway trusting another's report
it should not have.

**V17, connection and flow state pressure detection.** The window level rate
and entropy features, V7's port, TTL, and fingerprint histograms included,
all describe volume. None of them describe state: how many flows are open,
how long they stay open, or what fraction of a window's flows ever complete
a handshake. A distributed, low rate accumulation of long lived or half open
connections from many real, non spoofed sources reads as normal rate and
high entropy, the same numbers a legitimate high traffic period produces,
because nothing in the current feature set measures accumulation over more
than one window. Not limited to TCP: the same blind spot covers a UDP flood
built from many low rate pseudo flows that never carry a handshake to look
for in the first place, and it is the generalization this milestone targets,
not a TCP specific one.

Two parts, the same shape as V7.

Part one instruments both capture backends. `FLOWS` already tracks a
bounded set of flows; it gains a first seen timestamp and a small state
field, SYN_RECEIVED, ESTABLISHED, FIN_WAIT, TIME_WAIT, updated from the
flags already being read off every packet. The state distribution itself is
exported as a bounded, value keyed histogram, the same principle V7's
`PORT_HIST` and `TTL_HIST` established: keyed by the state enum, not by
source or flow, so its size is fixed by the number of states rather than by
how many flows or addresses an attacker can generate. `FLOWS` staying flow
keyed is an accepted, stated tradeoff rather than a gap left unnoticed: a
flood built from many low rate flows is exactly the shape that grows
`FLOWS` fastest, the same caveat already carried by `SOURCES` and `FLOWS`
today, extended rather than newly introduced. The wire format gains the
state distribution counts, a connection duration accumulator, and open and
closed flow counts for the window; Stage 2 derives the ratios (established,
incomplete, long lived) and a growth rate from them. Multiple observation
timescales, the fast and slow accumulation the raw window alone cannot
show, come from a second EWMA decay constant over the existing per window
cadence rather than a second polling interval or a second window close
path, the delicate code this project has already decided not to touch
twice.

Part two is traffic generation and retraining, the harder half in practice
if this project's own history with generator timing is any guide. Three new
shapes: low rate TCP state exhaustion (many connections opened slowly, few
completed or closed), the same pattern spread across many real sources
rather than one, and a UDP pseudo flow equivalent. The first of the three
already exists: `traffic-gen/scenarios/slowloris`, built on
`experiment/generalized-training` for the current V7 feature set, is a
single-source, real-handshake, slow-headers generator, exactly this shape.
It needs no rewrite here, only pointing at the new wire fields once they
exist; a single-source run was already enough to get real signal out of
it for the current feature set, so the "many real sources" variant is the
part actually new to this milestone. Captured, cleaned, and
merged into the training set the same way the V7 recapture was, retrained
with the existing RandomForest pipeline, and scored against the existing
Isolation Forest without retraining it first, since the point of an
unsupervised second model is to see whether it already reads the new class
as unlike its training data before it is ever shown one. Benchmarked
against the current, pre V17 model with `benchmark_fixed_threshold.py`'s
own LOSO methodology on the new classes specifically, not folded into the
aggregate accuracy figure where a small new class could hide inside a large
one.

Connection and flow state pressure becomes a new playbook trigger, using
V10's engine, and the mitigation response, rate limiting new connections
versus limiting concurrent connections per source versus the existing tiers,
is a playbook's job to sequence rather than a new enforcement tier grafted
onto the existing four. No new mitigation subsystem is built here for that
reason.

Ranked this late because it changes both capture backends and the wire
format a second time since V7, real kernel and verifier risk on top of
everything else already ahead of it, and because the classes it adds are
narrower than volumetric detection, worth less until the broader gaps
above it are closed.

**V18, kernel space inference and enforcement.** Since V6 the kernel counts
packets and user space decides. V18 moves the decision and the drop into the
kernel together: the trained Random Forest is compiled into an eBPF program,
so a verdict and the drop it triggers both happen at XDP, before the kernel
builds a socket buffer for the packet. The goal is fast inference and fast
enforcement at once.

The user space Random Forest stays in place as a fallback. If the kernel
program fails to load, is rejected by the verifier, fails its equivalence
check, or errors at runtime, the sensor reverts to the user space classifier
and enforcement path that runs today and keeps protecting the hosts. A kernel
fault degrades to V6 behaviour with a logged reason and a dashboard
indicator, and never takes the sensor down. The time that switch takes is a
number worth setting a target for. The live benchmark already measures the
same quantities for a capture mode change: downtime while the sensor
restarts, and rollback time back to the previous mode.

Placement. V18 comes after V17 for two reasons. It reuses what V14 builds:
the XDP blocking path, verifier experience, map based policy lookup, and
swapping a program in place. And it compiles against a fixed feature set, and
V17 is the last milestone on the roadmap that changes the features. The
fixed feature set stops being a blocker once the program is regenerated every
time the model retrains, potentially daily. A feature change from V17 then
becomes one more reason to recompile. The compile step joins the retrain
cycle V8 built, so it cannot drift into a separate file that goes stale:

1. Retrain the model (the V8 timer).
2. Compile it to an eBPF program.
3. Check the program against the user space model on identical inputs, and
   proceed only when the answers match. This check is a requirement for the
   design and is not built yet.
4. Swap the program into XDP through the V14 path.

Risks to check early. First, where the time goes. FLOD classifies once per
window and classifies no individual packet. If the slow part is collecting
the window, moving the classifier alone will not cut response time. The live
benchmark records the pieces of that path (window close to Stage 2 handoff,
inference, the enforcement call, and window close to rule applied) so the
breakdown can be measured during an attack in the simulated lab environment before any kernel work starts.
Second, floating point. Entropy and rates use it and BPF has none, so the
design needs an answer for how those features are produced inside the
kernel. Third, program size: a forest of trees per window has to fit the
verifier's instruction and stack limits.

Design direction, from a review of published kernel inference work. The
literature has compiled trees and forests in eBPF, and kernel and user space
DDoS splits where the kernel only counts and drops, but no measured design in
which a light kernel model decides clear cases and hands uncertain ones to a
full forest. V18 can take that shape:

- A small tree, or a few trees each on one feature group, decides confident
  windows in the kernel. A window that lands in an impure leaf, or splits the
  vote, goes up to the user space forest, which keeps the final say. The share
  handed up and the cost of the hand-off are measured, not assumed.
- The kernel tree keeps all three classes. A flash crowd must not be dropped
  because the fast path only knows attack and normal.
- Cut-offs are whole numbers written to a map by user space, which keeps all
  floating point work. A percent of baseline test becomes a cross
  multiplication (`rate * 100 > baseline * cutoff`). A tree held in a map
  changes without a reload; two model slots and a switch avoid a half written
  model being read.
- Before new cut-offs go live, the same saved windows are replayed through the
  float model and the whole number model, and the number of disagreements must
  stay under a set limit.
- Maps are per CPU and user space sums them today. A kernel side window
  snapshot needs `bpf_map_lookup_percpu_elem` (kernel 6.0 or later) or a BPF
  timer program.
- Egress stays out of the kernel model for the same reason it stays out of
  detection today.

Suggested order of work: prototype on its own branch after V14 lands, and
prove that the kernel output matches the user space model before anything
else. Treat the prototype as exploration. It becomes a committed milestone
once it earns that.

**V19, out-of-band, mirror-port deployment mode.** Not started, and blocked
on hardware: suitable switch or router mirror/SPAN capability is not
available yet to validate against, since the whole point is behaviour a
virtual switch or Linux bridge can only approximate. FLOD today sits on the
forwarding path, an ingress and an egress interface belonging to the same
box that enforces. This is a second deployment mode alongside that one, not
a replacement for it: a switch or router mirrors (SPANs) a copy of its
traffic to FLOD, which runs the existing detection pipeline unchanged,
entropy, the baselines, the models, and instead of enforcing locally with
iptables and ipset, sends a mitigation policy back to the forwarding device
to apply as an ACL or rate limit. Detection stays out of the forwarding
path entirely; a mirror port copies traffic rather than delaying it, so
nothing here adds a hop to normal forwarding.

The tradeoff is that mitigation becomes a feedback loop rather than a local
decision, so the time from detection to enforcement is a new quantity worth
measuring on its own: mirror delivery, feature extraction, classification,
policy generation, and rule application, each as its own figure, plus how
much traffic reaches the protected network during that window. V14's
firewall backend abstraction is related but not sufficient by itself: V14
chooses which local mechanism enforces on the same box, where this needs a
policy sent to and applied on a separate device entirely, authenticated,
with the same conservative handling of an uncertain classification this
project already applies locally, rule expiration and safe removal, and a
cap on how quickly new rules can be created. Early development does not
need real switching hardware: a virtual switch, a Linux bridge, or a mock
enforcement adapter behind an abstract ACL and rate-limit interface is
enough to build and test the feedback loop itself, with real hardware kept
as a later validation step once the pipeline works. Ranked last because it
is the only planned milestone with no path to validation right now, not
because of scope or difficulty.

**A portable feature set, experimental.** No milestone number yet. A model
trained on raw rate and entropy learns one network's scale, so it can misread
traffic on a network with a different rate or address pool. `FLOD_FEATURE_SET=portable`
trains on baseline-relative features instead (`rate_z`, `rate_ratio`, `entropy_z`,
plus the existing scale-free ratios), for all three models, and writes
`_portable` model files. The default stays `local`. It is developed on the
`experiment/generalized-training` branch and not merged. In the simulated lab
environment, with the held-out session rescaled to other traffic levels, the
raw feature set fell from 0.98 to 0.19 accuracy and the portable set from 0.95
to 0.87. What remains: an evaluation of the Isolation Forest against labels,
a second lab baseline at a different traffic level, and a replay of the public
CIC-DDoS2019 dataset through Stage 1. See
[Portable features](training.md#portable-features).

**Traffic scenarios beyond rate.** Most lab generators vary volume, which
teaches the models that a high rate means an attack. Scenarios where the rate
is held equal and other features must decide are needed: a spoofed flood at
the volume of a flash crowd, a low and slow flood, a pulsing flood, a constant
rate protocol shift, a flash crowd behind a few large NAT addresses, a slow
poisoning ramp, and each of these at several baseline levels. Each scenario
needs a volume matched pair with opposite labels. The generators live in
`traffic-gen/`.

**A possible future as a plugin for other platforms.** No milestone number,
and not a commitment: a direction to keep in mind. FLOD runs today as its own
gateway on Linux, with Stage 1 on the packet path and Stage 2 enforcing
through iptables and ipset. Firewall and router platforms such as OPNsense
and pfSense have plugin systems, and packaging FLOD as a plugin would let
people use it inside a firewall they already run. The main obstacle is that
those two are FreeBSD based and use pf, so neither the XDP and TC capture
nor the ipset enforcement would carry over. A port would need a capture
backend and an enforcement backend for each platform, with detection
(entropy, the baselines, the models) staying as it is, since it does not
depend on either. V14's firewall backend abstraction is the natural
starting point, and a libpcap capture already exists as the portable
option. Platforms that are Linux based would be closer to a packaging job.
Which platforms, and whether the effort is worth it, is undecided.

## Known Gaps

Moved to a dedicated file: [known-gaps.md](known-gaps.md). Gaps that have
since closed live in [Lessons Learned](lessons-learned.md).

## Benchmark: FLOD vs. Fixed Threshold

`scripts/benchmark_fixed_threshold.py` answers the question this
project's own thesis rests on: does an adaptive boundary actually beat a
static one, on real captured data, not just in the abstract. Run
offline against an already-captured training CSV, no live traffic
needed. Covers both trained models, not the RandomForest alone: the
RandomForest by Leave-One-Session-Out, the same held-out methodology
`stage2/train.py`'s own accuracy claims already rest on, and the
Isolation Forest under the same LOSO standard, which is stricter than
`stage2/train_isolation_forest.py`'s own self-evaluation (unsupervised,
so it has no held-out label to score against in production, but a
benchmark can hold it to a higher bar). Also reports real training
time, prediction latency and throughput, model size on disk, and this
process's own CPU time and peak memory, measured directly rather than
via an external sampler. Full methodology, hardware, and results:
[Benchmark Results](benchmark-results.md).

Three scenarios: Normal, Flash Crowd, DDoS, the classes the training
data's label column actually carries. Latest run, against the full
60,891 row, 21 session corrected dataset: RandomForest LOSO accuracy
0.997, precision 99.7%, recall 99.2%, false positive rate 0.1%. Fixed
threshold: precision 43.5%, recall 98.9%, false positive rate 52.5%.
The number that matters most: of real Flash Crowd traffic, the
RandomForest correctly left 100.0% alone, the fixed threshold flagged
all of it as an attack. A threshold set low enough to catch the DDoS
sessions here catches the legitimate surge too, because both read as an
elevated rate and rate is the only signal a fixed threshold has. The
Isolation Forest, evaluated the same way even though this is a narrower
question than what it is actually for, correctly left 100.0% of Flash
Crowd alone too.

```bash
python3 scripts/benchmark_fixed_threshold.py <path-to-training.csv>
```
