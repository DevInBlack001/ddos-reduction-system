# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**Order of work.** Gaps that no milestone owns are addressed before V13. The
only gap tied to a milestone is distributed low rate flow state pressure (V16);
it is done in that milestone's time. Every other gap is addressed before V13.

**Randomized source spoofing is not detected.** V7 added the features meant to
close this: source port entropy, TTL variance, and TCP option fingerprint
diversity, all invariant under address forgery, computed and sent over the wire
on both capture backends. On the current training set, `source_port_entropy`
ranks fourth of fourteen features by importance, and `ttl_variance` and
`fingerprint_diversity` contribute almost nothing, consistent with a
single-topology capture, one hop count, one attack tool's TCP stack. See
[detection.md](detection.md).

The 24 Dec 2026 validation run measured it in the simulated lab environment. A
`hping3 --rand-source` SYN flood with one TTL and window drew 0 DDoS verdicts and
no enforcement on both backends: Stage 1 flagged every window and Stage 2 called
them ordinary. The variant with a TTL and window per worker drew 38 verdicts
(kernel) and 58 (libpcap) in a 92 second phase, rate limited and never blocked.
The Isolation Forest flagged none of these windows. The training set holds no
randomized source DDoS session, so no model has seen this traffic. Closing it
takes a capture of those sessions (`lab/run_spoof_campaign.sh`), a retrain, and a
rerun of the attack sweep.

**CIC-DDoS2019 has no Flash Crowd class.** The zero-shot benchmark covers
Normal-versus-DDoS only, so it cannot show whether the models leave a legitimate
surge alone on external data. The CIC benign false positive measurement is done
(RandomForest 0.6%, GradientBoosting 1.4%, Isolation Forest 0.5%; see
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)).
The Mendeley Flash Crowd dataset holds HTTP request logs with no packet level
features, so it cannot be replayed; see
[benchmark-results.md](benchmark-results.md#mendeley-flash-crowd-dataset-assessment).
Flash Crowd behaviour is measured on the simulated lab environment only.

**The network path shift stage has run once with help.** `tc` is installed on
the generator hosts, and the benchmark applies `netem` (40 ms delay, 10 ms
jitter, 0.5% loss by default) to their own interfaces, never the gateway's
capture interface. In the 24 Dec 2026 validation run, in the simulated lab
environment, Normal plus Flash Crowd drew 0 verdicts under the shift on both
backends, and the attack drew 828 verdicts and 315 blocks (kernel) and 921
verdicts and 315 blocks (libpcap). The stage's host loop shaped only the first
host, because `ssh` read the host list from standard input, so the attacker was
shaped by hand in that run. Open until the loop is fixed and the stage runs
unaided with both hosts shaped.

**The kernel-vs-libpcap calibration spread has one biased sample.** The 24 Dec
2026 validation run reports calibration across runs per target
(`scripts/analyze_live_benchmark.py`). Target 10.0.0.3 spent 41% of the kernel
calibration sample flagged, and the floors were applied anyway, because the
benchmark runs `calibrate.py` without `--apply` and applies the floors itself, so
the refusal in `--apply` never ran. `calibrate.py --strict` now refuses a biased
sample without `--apply`, and the benchmark passes it. Open until a live
calibration under flagged traffic shows the refusal.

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
