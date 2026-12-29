# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**Order of work.** The only gap tied to a milestone is distributed low rate flow
state pressure (V16), which waits for that milestone. Every other gap below is
open with no milestone assigned, and is fixed and validated on the simulated lab
environment before it is closed.

**The kernel backend drew many DDoS verdicts on the TTL crowd repeats on 29 Dec.** In
`session_20261229T122909Z` the three repeats drew 425, 584 and 458 verdicts in about 1,550
windows each (rate only anomalies in nearly every window, no blocks, 4 to 22 rate limits),
while libpcap drew 116, 1 and 1 and neither backend drew any on 28 Dec. The cause is not
traced. Candidates are the floors that calibration derived for that run on the kernel
backend (rate floor 5.2, entropy floor 0.3953) and the 2.8.2 baseline change. It is
fixed and validated on a rerun of the TTL repeats with the calibrated floors recorded, and
then closed.

**The validation of the empty window fix covers one case.** `scripts/validate_empty_windows.sh`
runs the kernel backend only, starts under traffic, and does not test a source that keeps
windows under `--entropy-learn-min-packets` on purpose or compare recall and false positives
with and without the fix. It gains a capture mode parameter, an idle cold start, a low
rate scenario around the threshold and a detection comparison, and is closed once they pass.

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
more than one window or the completion state of a flow. Closing this
needs the wire format and capture backend changes V16 already plans;
blocked on that milestone and is not open on its own.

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
