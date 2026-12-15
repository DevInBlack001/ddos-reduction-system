# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**The confidence gate depends on tree depth.** The depth sweep picks depth
3 (tied with 4 and 5 at 0.997). At depth 3 the Random Forest's probability
on live DDoS windows tops out near 0.86, so a 0.90 gate accepts 2.7% to
26% of them depending on which rows a run sees, and 71% of the rejected
rows sit between 0.85 and 0.90. At depth 4 the same rows clear 0.90 93% of
the time with the same accuracy. Choosing a depth rule or a threshold that
makes the gate meaningful is open. Tuning work against data already in
hand, no capture or infrastructure needed. See
[training.md](training.md#confidence-and-tree-depth).

**The training set and the deployed sigma floors are captured under
different tuning.** The canonical training set has `sigma_h` near 0.05 to
0.08 and `sigma_r` pinned at 50.0 in 57% of rows. A gateway running
recalibrated floors writes `sigma_h` 0.4944, later 0.2263 and about 0.08,
and a different `sigma_r` range. The Random Forest ignores both columns,
the Isolation Forest measured 2026-09-18 flags 100% of the gateway's
Normal and Flash Crowd rows as outliers, 27.3% and 0.0% with only those
two columns swapped into the training set's range. This accounts for most
of the Isolation Forest labeling nearly every live window `Anomalous`.
Fixing it takes a recapture of all three labels under the floors that
will be deployed, or training the Isolation Forest on rows from the
deployed regime. Do not merge gateway captures into the older training
set until then. Resolvable with the lab environment already available,
a recapture session, no new hardware or milestone. See
[training.md](training.md#capture-under-the-tuning-you-deploy).

**Randomized source spoofing detection is shipped but unproven.** V7 added
the features meant to close this: source port entropy, TTL variance, and
TCP option fingerprint diversity, all invariant under address forgery,
computed and sent over the wire on both capture backends. On the current
training set, `source_port_entropy` ranks fourth of fourteen features by
importance, and `ttl_variance` and `fingerprint_diversity` contribute
almost nothing, consistent with a single-topology capture, one hop count,
one attack tool's TCP stack. See [detection.md](detection.md). Closing
this needs a more topologically varied capture, more lab setup than the
two gaps above but nothing outside the current lab environment.

**The CIC-DDoS2019 zero-shot benchmark measures attack recall, not
accuracy, and does not cover Flash Crowd.** No CIC-DDoS2019 benign
traffic was replayed, only its two attack chunks, so there is no
external, CIC-sourced false-positive measurement; the RandomForest's
own LOSO false positive rate on this project's lab data (0.1%) is the
only false-positive figure that exists for this classifier. Replaying
some of CIC-DDoS2019's own benign flows is the natural next step and
has not been done. CIC-DDoS2019 also has no Flash Crowd class, so the
benchmark only tests Normal-vs-DDoS recall, not whether the models
still leave a legitimate traffic surge alone on external data. See
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability).

**The v1.3.0 live benchmark run's phase-by-phase breakdown cannot be
reconstructed.** `benchmark_live.sh`'s own phase tracking stopped
recording four phases early in that run; `phase_boundaries.tsv` has no
boundary past "Normal + Flash Crowd" while detection activity
continued for roughly 35 more minutes after that. The run's totals
stand, but which phase produced which verdict, including whether Flash
Crowd traffic ever escalated to a DDoS verdict, is not known for most
of it. A clean rerun with working phase attribution is needed before
that run's numbers are treated as a detection-accuracy result. See
[benchmark-live-v1.3.0.md](benchmark-live-v1.3.0.md#system-health-recording-first-run).

**Network-path-level distribution shift is untested.** The v1.3.0 live
benchmark's generalization check covers traffic-shape shift (request
timing, protocol weighting) but not the network path itself: latency,
jitter, packet loss, MTU changes, or an added routing hop between
sensor and target. The lab's attacker and flash-crowd VMs have no
outbound internet access to install `tc` on, and applying `tc netem`
on the sensor's own XDP-bound capture interface instead silently broke
packet counting. Closing this needs `netem` applied somewhere other
than that interface, or internet access on the generator VMs. See
[benchmark-live-v1.3.0.md](benchmark-live-v1.3.0.md#distribution-shift-follow-up).

**The kernel-vs-libpcap clean comparison's calibration and run-to-run
spread are unverified.** One target (10.0.0.5) had 40% of its windows
flagged during calibration against the others' 0.6% to 4.1%, so its
floors may be biased, and each backend's clean run is a single run
from a different session about 20 hours apart, so the run-to-run
spread is unknown. See
[benchmark-backends.md](benchmark-backends.md#the-clean-comparison-2026-09-20).

**Distributed, low rate connection and flow state pressure is not
detected.** A low rate accumulation of long lived or half open
connections, or an equivalent build up of low rate UDP pseudo flows,
spread across many real, non spoofed sources reads as normal rate and
high entropy today, the same numbers a legitimate high traffic period
produces. Nothing in the current feature set measures accumulation over
more than one window or the completion state of a flow. Closing this
needs the wire format and capture backend changes V16 already plans;
blocked on that milestone rather than open on its own.

**A new institution with no prior logs has nothing to train the first
models on.** Stage 1's baseline calibration works from zero: warm-up
learns a target's own rate and entropy from its live traffic starting at
first boot, and `scripts/calibrate.py` derives sigma floors the same way,
no prior dataset needed. The RandomForest and Isolation Forest are fit
offline against a labeled feature CSV, and a fresh deployment has no such
CSV of its own. It structurally cannot generate the DDoS or Flash Crowd
rows within any reasonable pilot window: an institution's network will
not organically produce a real attack or a real surge to label just
because a sensor is watching. Once a first model exists for a given
institution, the rest of the pipeline already handles ongoing
improvement: `anomalous_capture.csv`, confidence gated auto labeling, and
periodic retraining were all built for that. The open question is where
the very first labeled DDoS and Flash Crowd rows for a brand new network
come from.

If the institution already keeps its own traffic logs, those can be
labeled against that institution's own history, sidestepping the cold
start for the sessions the logs already cover. Not every institution
will have logs in a usable form, or logs covering an actual attack or
surge, so this only closes the gap where it happens to apply. No
milestone on the roadmap covers this; it depends on a specific
institution's cooperation, authorization, and possibly hardware to
generate seed traffic on their network, resources outside the project's
own lab environment, which is why it sits last.

The portable feature set (`FLOD_FEATURE_SET=portable`) answers the
other half of this gap: a model trained once on this project's own lab
traffic is the first model a brand new institution gets, deployed with
no local training at all, rather than nothing. The CIC-DDoS2019
zero-shot result above is evidence this first model catches real
attacks on a network it never saw. `anomalous_capture.csv`, confidence
gated auto labeling, and periodic retraining then build a real
local dataset in the background under that protection, for an eventual
local retrain. The false positive rate on a brand new institution's
own legitimate traffic is now measured too, by replaying CIC-DDoS2019's
own benign traffic rather than just its attack traffic: RandomForest
0.6%, GradientBoosting 1.4%, Isolation Forest 0.5%, on top of attack
recall of 100.0%, 100.0%, and 30.5%. Full numbers in
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability).

**The Isolation Forest's attack recall drops under the portable
feature set.** Held to the same Leave-One-Session-Out standard under
both feature sets (see
[benchmark-results.md](benchmark-results.md#isolation-forest-leave-one-session-out)
and its portable-set section just after it), held-out DDoS recall under
the portable set stays far below the local set's 51.1%.

One real, confirmed cause has been found and fixed:
`stage2/portable_features.py`'s `rate_ratio` had no floor on its
denominator, and `rate_z`'s own floor shrank to nothing exactly when
`mean_r` itself was near zero, which 18.5% of rows in this project's
own merged training set are, across all three labels. That produced
rate_ratio values up to 11 million on otherwise ordinary rows,
regardless of label. An Isolation Forest isolates extreme values
fastest by design, so it was spending its contamination budget on
these label-independent artifacts instead of actual DDoS rows. Fixed
by flooring `mean_r` at an absolute 1.0 pps (`FLOD_RATE_FLOOR_PPS`,
configurable) before it is used as a denominator anywhere.

That fix is real and measurable: precision rose from 65.6% to 67.9%,
false positive rate fell from 5.2% to 4.7%, Flash Crowd retention rose
from 98.3% to 99.3%, and the LOSO run itself took half the wall time
(819.0s against 1641.4s), all on the identical 109,899-row, 771-session
dataset. Recall barely moved, 29.5% to 30.0%, so the fix was not the
whole story.

A second cause remains open, not yet verified: the portable set drops
9 absolute-scale columns (`entropy`, `ewma_rate`, `mean_h`, `mean_r`,
`sigma_h`, `sigma_r`, `delta_rate`, `delta_entropy`, `dominant_rate`)
in favor of 3 normalized ones (`rate_z`, `rate_ratio`, `entropy_z`).
The RandomForest does not show this recall drop under the same
portable set, including on the zero-shot CIC-DDoS2019 test, so the
loss seems specific to how an unsupervised density method uses these
features: normalizing against a target's own baseline may remove
exactly the absolute-scale separation an Isolation Forest needs, where
a supervised model can still combine the normalized features
nonlinearly against a label. Open.

## The lab's attack volume cannot degrade an unconstrained victim fixture

Tested in the simulated lab environment with the gateway fully
unprotected: even an in-kernel `pktgen` flood (`traffic-gen/attacker/
attack_pktgen`), delivering up to roughly 100 Mbit/s and 90,000 pps to
the victim, produced no measurable load or availability impact on the
victim fixture (a single nginx worker on a 1-vCPU VM). This is a
lab-scale capacity limit (shared host CPU across four VMs, and a
lightweight fixture that is simply cheap to serve), not evidence that
volumetric floods are harmless.

To make a flood within this lab's reach actually threaten the victim,
the victim's own resources were constrained instead of scaling the
attack further: its vCPU is capped to 30% of one core
(`virsh schedinfo`), and its own NIC carries a permanent, SSH-exempted
bidirectional 1mbit cap (`traffic-gen/victim/victim_tc_cap.start`,
installed as an OpenRC boot script so it survives reboot). With both
caps and the gateway unprotected, the flood does saturate the victim's
ingress (confirmed: ~98.5% of attack packets dropped at the cap), but a
UDP flood is ingress-only traffic, and the cap's egress budget (an
independent `tc htb`, not shared with the ingress policer) is untouched
by it. A benchmark run measuring an actual file download's throughput
during the attack showed no slowdown versus the no-attack baseline for
exactly this reason, while Flash Crowd's own bidirectional traffic
(real requests in, real responses out) did show a real slowdown in the
same setup, since it contends on both directions.

A single shared ingress+egress budget, closer to how a real cheap
uplink actually works (one physical medium shared between upload and
download, not two independent pipes), is the fix if a pure-flood-shape
attack needs to visibly compete with content delivery; not implemented
yet. A genuine Layer-7 connection-exhaustion attack (`traffic-gen/
scenarios/slowloris`, already in this repo) does reliably take the
unprotected victim down via its own nginx worker-connection limit, but
that is explicitly outside FLOD's Layer-4 volumetric detection scope,
so it is not used as the benchmark's attack. Open.
