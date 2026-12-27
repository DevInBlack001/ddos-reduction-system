# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**Order of work.** Gaps that no milestone owns are addressed before V13. The
only gap tied to a milestone is distributed low rate flow state pressure (V16);
it is done in that milestone's time. Every other gap is addressed before V13.

**A forged flood with one TTL and one TCP window draws a verdict on few windows.**
The aggregate mitigation is in place (2.7.0): a victim limit caps the protected
host after three DDoS windows with no source blocked. In the simulated lab
environment on 27 Dec 2026 it was installed within 2 seconds of a forged source
flood starting on all five hosts, dropped 982,134 packets, and cut the forwarded
traffic at the busiest interval from 172,732 packets to 13,198. Detection of the
single TTL variant on its own stays low: in the 27 Dec benchmark Stage 2 gave a
DDoS verdict on 33.6% (kernel) and 7.0% (libpcap) of flagged windows, against 85 to
99% for the varied and mixed variants. `source_port_entropy`, `ttl_variance` and
`fingerprint_diversity` are weak where every forged packet carries one TTL and one
window. The limit still engages, because it needs three DDoS windows in a row and
not a verdict on every window. A capture with more attack tools and TTL profiles
(`lab/campaign/attack_raw_spoof`, `spoof.sh` mode `mixed`) is ready and needs a
capture and retrain session. See [detection.md](detection.md).

**The libpcap backend keeps its exact source table per protected host and the kernel
backend one table for all of them.** The same `--max-sources` therefore fills at
different points on the two backends. Sources past the table are summarised by the
sketch on both, so entropy agrees (0.9876 kernel against 0.9761 libpcap on the
same forged flood). Documented, not planned to change.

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
