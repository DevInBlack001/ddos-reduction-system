# Known Gaps

See [Roadmap](roadmap.md) for planned milestones and
[Lessons Learned](lessons-learned.md) for gaps that were here and are now
closed. Ordered easiest and most self-contained first, hardest and most
resource-dependent last.

**Order of work.** Gaps that no milestone owns are addressed before V13. The
only gap tied to a milestone is distributed low rate flow state pressure (V16);
it is done in that milestone's time. Every other gap is addressed before V13.

**Randomized source spoofing is detected but never blocked, and the fixed variant
only in part.** The spoof retrain of 25 Dec 2026 closed the detection side: in the
simulated lab environment the varied variant (a TTL and window per worker) drew a
DDoS verdict on 75 to 100% of windows and the fixed variant (one TTL and window) on
16 to 36%, against 0 and 38 verdicts on 24 Dec (see
[the 25 Dec section](benchmark-backends.md#results)). Spoof phases draw rate limits
and no blocks: each spoofed source sends about one packet, so no single source
reaches a per source block bar. `source_port_entropy`, `ttl_variance` and
`fingerprint_diversity` stay weak features on a single-topology capture, one hop
count and one attack tool's TCP stack; `ttl_variance` has a permutation importance of
0.05 in the RandomForest. Open: a mitigation that works on the aggregate (a victim
level limit on the spoofed traffic) and a capture with more than one TTL and attack
tool. The owner set this aside on 25 Dec 2026. See [detection.md](detection.md).

**The block bar can sit above real attack sources.** The Stage 2 per source bar is
capped at 20 times the victim's calm rate, and the calm rate rises with sustained
Normal crowd traffic. In the 25 Dec 2026 kernel validation runs the bar entering the
shaped attack phase was about 2,100 pps and the sources sent about 680 pps, so the
phase drew 818 verdicts, 51 rate limits and about 2,000,000 firewall drops, and no
blocks (280 in the earlier run, when the bar was 300). Open until the ceiling
follows attack sources, not only the calm rate.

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
