# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**Order of work.** The only gap tied to a milestone is distributed low rate flow
state pressure (V16), which waits for that milestone. Every other gap below is
open with no milestone assigned, and is fixed and validated on the simulated lab
environment before it is closed.

**Bursty and sparse legitimate traffic is flagged on rate by the sensor in the isolation
test.** With the saved baseline learned from the same traffic, `scripts/validate_v15_isolation.sh`
fails its "legitimate traffic alone stays under 5% flagged" check on the bursty and sparse
mixes: libpcap 65 to 85% of seconds (bursty, two runs) and 35% (sparse), kernel 80% (bursty,
one run of two). The steady and NAT mixes pass on both backends. A second counts as flagged
when any of the five protected hosts is flagged, and the baseline of a bursty host has a
standard deviation of 50 to 90% of its mean while the boundary is the mean plus `--k`
(default 2.0) deviations, so bursts of 28 to 48 packets a second cross a boundary near 22.
The attack checks pass on every mix. Open, and addressed during V16: a boundary that fits
bursty and sparse traffic, or a stated limit for it, then a rerun of both mixes on both
backends.

**The libpcap backend keeps its exact source table per protected host and the kernel
backend one table for all of them.** The same `--max-sources` therefore fills at
different points on the two backends. Sources past the table are summarised by the
sketch on both, so entropy agrees (0.9876 kernel against 0.9761 libpcap on the
same forged flood). Documented, with no change planned.

**The kernel sketch promotes heavy sources per CPU.** A source is promoted to the
exact set when its estimate on one CPU reaches `--sketch-promote-packets`, so on a
host with many receive queues the effective bar is that value times the CPU count.
No failure was seen in the lab (4 CPUs). Open for a host with many queues.

**CIC-DDoS2019 has no Flash Crowd class.** The zero-shot benchmark covers
Normal-versus-DDoS only, so it cannot show whether the models leave a legitimate
surge alone on external data. The CIC benign false positive measurement is done
(RandomForest 0.6%, GradientBoosting 1.4%, Isolation Forest 0.5%; see
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)).
The Mendeley Flash Crowd dataset holds HTTP request logs with no packet level
features, so it cannot be replayed; see
[benchmark-results.md](benchmark-results.md#mendeley-flash-crowd-dataset-assessment).
Flash Crowd behaviour is measured on the simulated lab environment only.

**Distributed, low rate connection and flow state pressure is not
detected.** A low rate accumulation of long lived or half open
connections, or an equivalent build up of low rate UDP pseudo flows,
spread across many real, non spoofed sources reads as normal rate and
high entropy today, the same numbers a legitimate high traffic period
produces. Nothing in the current feature set measures accumulation over
more than one window or the completion state of a flow. V16 part one now
measures flow state (see [flow-state-scope.md](flow-state-scope.md)), but the
deployed models do not read the new values yet. This stays open until part two
captures labelled flow state traffic in the simulated lab environment, retrains
and validates.

**A new institution with no prior logs starts on published models.** The
cold start path is documented in
[training.md](training.md#the-first-days-on-a-new-network): the signed portable
models, warm-up, calibration, review of doubted windows, seeded attack traffic
with the operator's authorization, and retraining. The lab cannot supply a second
institution's traffic, so how well the published models fit another network is
measured only through the CIC-DDoS2019 zero-shot results (RandomForest 0.6%
false positives, GradientBoosting 1.4%, Isolation Forest 0.5%; attack recall
100.0%, 100.0% and 30.5%; see
[benchmark-results.md](benchmark-results.md#cic-ddos2019-zero-shot-portability)).
Open until an outside institution runs it.
