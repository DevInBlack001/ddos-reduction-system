# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**Order of work.** Gaps that no milestone owns are addressed before V13. The
only gap tied to a milestone is distributed low rate flow state pressure (V16);
it is done in that milestone's time. Every other gap is addressed before V13.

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

**CIC-DDoS2019 has no Flash Crowd class.** The zero-shot benchmark covers
Normal-versus-DDoS only, so it cannot show whether the models leave a legitimate
surge alone on external data. The CIC benign false positive measurement is done
(RandomForest 0.6%, GradientBoosting 1.4%, Isolation Forest 0.5%; see
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)).
The Mendeley Flash Crowd dataset holds HTTP request logs with no packet level
features, so it cannot be replayed; see
[benchmark-results.md](benchmark-results.md#mendeley-flash-crowd-dataset-assessment).
Flash Crowd behaviour is measured on the simulated lab environment only.

**The v1.3.0 live benchmark run's phase-by-phase breakdown cannot be
reconstructed, and is superseded.** `phase_boundaries.tsv` stopped recording
four phases early in that run, so which phase produced which verdict is not
known for most of it. The totals stand but that run is not a detection accuracy
result. Every run from 19 Dec 2026 onward records every phase boundary and
carries the per phase figures in [benchmark-backends.md](benchmark-backends.md);
use those. See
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

**A new institution with no prior logs starts on published models.** The
cold start path is documented in
[training.md](training.md#the-first-days-on-a-new-network): the signed portable
models, warm-up, calibration, review of doubted windows, seeded attack traffic
with the owner's authorization, and retraining. The lab cannot supply a second
institution's traffic, so how well the published models fit another network is
measured only through the CIC-DDoS2019 zero-shot results (RandomForest 0.6%
false positives, GradientBoosting 1.4%, Isolation Forest 0.5%; attack recall
100.0%, 100.0% and 30.5%; see
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)).
Open until an outside institution runs it.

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

## Two benchmark report figures need a different reading

Resolved; see [Lessons Learned](lessons-learned.md#a-verdict-share-above-100-percent). Runs analysed before 24 Dec 2026 (benchmark-backends.md) keep the old counting; rerun the analysis for corrected figures.

## A UDP flood could not degrade even an unprotected victim fixture

Resolved; see [Lessons Learned](lessons-learned.md#a-pure-flood-saturated-ingress-and-still-never-touched-the-victims-own-content).

## Flash Crowd traffic with per-source TTL diversity is called an attack

In the 20 Dec 2026 follow-up runs, the `normal_flashcrowd` phase with the `ttl`
Flash Crowd variant and `baseline_ttl` Normal traffic produced 308 and 352 DDoS
verdicts on the retrained and the earlier models, against 2 to 19 for the `hot`
variant in the other run. Both model sets call this traffic an attack, so the
retrain did not cause it. The cause is not established.

After the 22 Dec 2026 retrain on a set with TTL diverse Normal and Flash Crowd
sessions, the same phase drew 0 verdicts in the simulated lab environment. One
phase in one run supports this, so it stays open until a repeat confirms it.

## Normal and Flash Crowd traffic drawing DDoS verdicts

In the 23 and 24 Dec 2026 benchmarks, `normal`, `flash_crowd` and `normal_flashcrowd`
drew 1 to 4 DDoS verdicts per run. Placing each verdict inside its phase (7 runs,
`scripts/analyze_live_benchmark.py`) shows that most sit at a phase boundary: 0.0 to
1.5 seconds after a phase starts (the previous flood still draining) or 120.4 to
121.0 and 150.3 seconds in (the next phase's generators starting before the
recorded boundary). Four verdicts across the 7 runs fall mid phase: `normal` at
74.2, 83.4 and 114.8 seconds, `flash_crowd` at 51.4 seconds, each a single window,
rate limited and never blocked (the block hysteresis needs two consecutive windows).

The analysis now reports boundary verdicts apart from mid phase verdicts
(`--boundary-margin-secs`, default 3). The mid phase single window verdicts
remain; the next benchmark run measures them again with the retrained models.

