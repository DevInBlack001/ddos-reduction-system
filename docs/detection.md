# Detection

Three quantities per window, compared against a baseline the sensor maintains
itself.

## Welford's Online Variance

**File:** `stage1/src/welford.rs`

Tracking a running mean and standard deviation without storing every past
value. Accumulating a sum and a sum of squares and subtracting causes
catastrophic cancellation: two large numbers nearly cancel, leaving a result
dominated by floating point error, sometimes negative.

Each new sample runs five steps:

```
n     += 1
delta  = x - mean          surprise against the old mean
mean  += delta / n         shift the centre toward x
delta2 = x - mean          surprise against the new mean
M2    += delta * delta2    accumulate the cross product
```

Then `variance = M2 / (n - 1)`.

The two deltas are the point. `delta` measures how surprising the sample was
before the mean moved, `delta2` how far it still is after. Their product is the
exact correction that carries the sum of squares from the old mean to the new
one in a single step, with no stored history and no cancellation.

**Recency cap.** After long uptime `n` grows large, `delta / n` approaches
zero, and the mean freezes. The sample count is capped at 500. Once capped
every sample still runs the full update, and `M2` also decays exponentially so
the variance stays consistent with the mean's fixed recency window.

That makes this a bounded memory approximation of Welford's algorithm once
capped, so the variance is approximate. Cite it as such, as an approximation of
Welford (1962).

**Warm up.** The first 200 windows are excluded from anomaly evaluation.
Variance on a handful of samples is meaningless.

**Golden test.** `[4, 7, 13, 16]` gives mean 10.0 and variance 30.0 exactly,
verified on every test run.

## Smoothed Rate

**File:** `stage1/src/ewma.rs`

A packet rate that reacts to floods without being thrown by one bursty interval
or a scheduling delay.

The rate is computed once per window from the window's own elapsed time, not
per packet. Per packet updates suffer badly from timing jitter caused by
interrupt coalescing and virtualisation scheduling.

```
window_rate = packets_received / window_duration_seconds
ewma_new    = alpha * window_rate + (1 - alpha) * ewma_old
```

`alpha` controls responsiveness and is set with `--alpha`. Higher reacts faster
and is noisier, lower is smoother and slower. The default of 0.125 is a
conventional starting point for exponential smoothing that has not been proven
optimal for this use.

**It never resets.** Unlike entropy, which is computed fresh each window, the
rate carries memory across windows deliberately. A flood that ramps up
gradually is still caught because the accumulated rate keeps rising.

## Shannon Source Entropy

**File:** `stage1/src/entropy.rs`

Packet count alone cannot separate a flood from a flash crowd, since both are
high volume. Counting unique addresses misses the shape of the distribution:
ten addresses sending five packets each looks identical to one sending 41 and
nine sending one. Entropy captures the whole distribution in one number.

```
H_raw  = -sum( p(x) * log2(p(x)) )
H_norm = H_raw / log2(N)              N = unique source addresses
```

| Traffic | Normalized entropy |
|-|-|
| All packets from one address | 0.00, total concentration |
| Somewhat mixed | around 0.50 |
| Evenly spread | 1.00, maximum diversity |

Entropy falls during a concentrated flood, so the alarm fires when it drops
below its boundary.

**It resets every window.** The counter is cleared after each computation.
Entropy describes this window's diversity, not a trend. The trend is what the
Welford accumulator holds.

**A sample size gate applies.** Entropy is 0.0 both for an empty window and for
one where a single client happened to be the only one active. Neither is a
flood, and on the entropy figure alone neither is distinguishable from one.

Windows below `--entropy-min-packets` (default 100) therefore cannot raise an
entropy anomaly. Concentration only means something when there were enough
packets for it to be surprising: "every packet came from one source" is
trivially true when there was one participant.

The same gate applies to the cooldown: a window below `--entropy-min-packets` does
not count as a real entropy anomaly, so an empty window cannot re-arm it. A window
with fewer than `--entropy-learn-min-packets` packets (default 5, a starting point)
does not update the entropy baseline, during warm-up or after it, because an empty
window reads 0.0 and would pull the baseline mean down and widen its spread.

Warm-up ends when the rate and the entropy baselines each have 200 samples. Windows
that add no entropy sample slow that down, so an idle target would stay in warm-up
indefinitely. `--warmup-max-windows` (default 400, a starting point) ends warm-up once
the rate baseline has that many windows. An entropy baseline that is still young at
that point learns from the first busy windows without the outlier gate, which only
applies once it has 200 samples.

This is deliberately separate from the threshold that decides when a window
closes, which is much lower. Sharing one number would mean that raising the
anomaly bar silently changed the windowing.

### Spoofing Inverts This

A randomized source flood forges a different address on nearly every packet.
That raises entropy toward 1.0 and drives the dominant source ratio toward
zero, presenting as the opposite of the signature above.

Two consequences follow, neither hypothetical:

The entropy alarm cannot fire, because entropy is high.

The rate alarm is harder to trip. Entropy guided scaling widens `k` when
entropy is high, so a high entropy flood raises its own detection threshold.
Only the emergency multiplier still applies: a rate more than
`--emergency-volume-sigma` (default 10.0) standard deviations above the mean
bypasses entropy scaling regardless of how high entropy has climbed.

Such a flood below that bar tends to be classified as a flash crowd.
Enforcement would not help much even if it were classified correctly:
blocking forged addresses blocks whoever really owns them while the
attacker stays unaffected.

Closing this needs features invariant under address forgery: source port
entropy, TTL variance, and TCP option fingerprint diversity. For what these
three measure and why, in plain language, see
[Explainer](explainer.md#measurements-that-do-not-depend-on-the-senders-claimed-address).
All three are
now computed per window (V7) and sent over the wire, on both capture
backends, using per window histograms keyed by the value itself (port
number, TTL, fingerprint bucket), so none of
them inherit `SOURCES`'s fillability problem. See [ipc.md](ipc.md) for the
wire format and the reasoning in full.

Computing and transmitting the features is not the same as the classifier
using them well. The shipped RandomForest is now trained on a capture that
includes all three. On the 135,309 row v11 set (held out sessions, 28 Dec 2026),
shuffling `ttl_variance` costs 0.042 accuracy and `source_port_entropy` 0.041, so both
carry real weight, while `fingerprint_diversity` costs 0.0005 and still contributes
almost nothing. That fits a lab where the generators reach only a few of the 64
TCP fingerprint buckets, which is a limit of the generators.
See [training.md](training.md) for how to retrain as more varied traffic is
captured.

Detecting a randomized source flood is also a narrower problem than
stopping one: blocking a forged address still blocks whoever really owns
it, while the attacker goes free. These features close the detection
blind spot; they do not by
themselves make enforcement against a spoofed flood safe.

A second, unsupervised model complements the RandomForest for a related but
distinct gap: an attack shaped differently from anything in the training
set has no guaranteed reason to trip a supervised classifier at all,
regardless of what features it is given. An Isolation Forest, trained on
the same feature set and fitted on Normal and Flash Crowd rows only, runs alongside the
RandomForest at classification time and flags a window as `Anomalous` when the
RandomForest calls it ordinary but the Isolation Forest finds it unlike
ordinary traffic in the training distribution. It does not drive enforcement; see
[enforcement.md](enforcement.md#classification) for how the two models
combine and [training.md](training.md#the-isolation-forest) for how it is
trained.

The Isolation Forest fits on every feature column, including the sensor's own
learned standard deviations (`sigma_h` and `sigma_r`). Trained on a training set
captured under different sigma floors than the ones deployed, it flags most
live windows as outliers because those two columns sit outside anything it
saw. Capture under the tuning you will deploy; see
[training.md](training.md#capture-under-the-tuning-you-deploy).

## The Anomaly Boundary

**Files:** `stage1/src/welford.rs`, `analysis.rs`, `state.rs`

| Metric | Fires when | Meaning |
|-|-|-|
| Rate | `r > mean_r + k * sigma_r` | Volume above normal |
| Entropy | `h < mean_h - k * sigma_h` | Diversity collapsed |

`k` defaults to 2.0 and is set with `--k`. Two standard deviations covers about
95 percent of a normal distribution.

The dashboard's per target view plots the live rate against exactly this
boundary and the learned baseline mean, alongside the egress based
mitigation effectiveness measurement from
[architecture.md](architecture.md#egress-measurement):

![A protected target's detail view: live rate against its upper threshold and baseline mean, and the ingress/egress comparison behind the mitigation effectiveness figure](images/dashboard-target-monitor.png)

Flags are a bitmask:

| Flag | Meaning |
|-|-|
| `0x01` | Rate only. Volumetric but diverse, possibly a flash crowd |
| `0x02` | Entropy only. Concentrated, lower volume |
| `0x03` | Both. High volume from a concentrated source |

Stage 2 takes this flag plus the rest of the feature vector and makes the final
call.

### Bounds on Sigma

Both standard deviations are clamped, and the floors matter more than the
ceilings.

| Setting | Default |
|-|-|
| `--entropy-sigma-floor` | 0.05 |
| `--entropy-sigma-ceiling` | 0.15 |
| `--rate-sigma-floor` | 50.0 |
| `--rate-sigma-floor-ratio` | 0.24 |
| `--rate-sigma-ceiling-ratio` | 0.4 |
| `--rate-sigma-ceiling-floor` | 10000.0 |

Without a floor the boundary collapses onto the mean. Entropy is normalized to
[0, 1], so a baseline learned during uniform traffic produces a standard
deviation near zero, `mean - k * sigma` lands on `mean`, and about half of
ordinary windows fall below their own mean by definition. That is a degenerate
statistic, which makes a poor detector, and it spends the margin needed to
recognise a real flood.

The rate sigma floor is `--rate-sigma-floor-ratio` of the target's own mean,
or `--rate-sigma-floor`, whichever is larger (V9). A single global floor
cannot fit hosts spanning a wide range of mean rates: sized for the busiest
host it leaves a quiet host needing several times its own normal volume
before anything trips, and sized for the quietest it flags the busiest
continuously, which freezes that host's baseline before its standard
deviation can ever grow to reflect real variation. Scaling against each
target's own mean gives every host its own floor, with the absolute value
remaining as a backstop for a target still near zero during warm-up. The
rate sigma ceiling works the same way, one line below in the same
expression: `--rate-sigma-ceiling-ratio` of the mean, or
`--rate-sigma-ceiling-floor`, whichever is larger, so the boundary can widen
with variable traffic without drifting so far that nothing ever
trips it. The floor ratio must stay below the ceiling ratio; the sensor
warns at startup if it does not, since `raw.max(floor).min(ceiling)` would
otherwise resolve silently in the ceiling's favour.

The defaults are starting points that have not been proven optimal. The right floor
depends on how much a given network's traffic naturally varies, which is why
it is exposed as a flag.

### Choosing Targets

Protect the services, not the machine in front of them. A gateway carries its
own management traffic, from many sources, at a volume and variability that
has nothing in common with the hosts behind it, and its address usually sits
in the same range. `--victim-subnet` sweeps it in; `--victim-ips` does not.

Including one is expensive twice over. Its spread sets the global floors, so
every real target is measured against a number derived from infrastructure.
And because those floors then fit it badly, it flags continuously, which means
the enforcement tiers throttle the sources talking to it. On a gateway those
sources are the operators and the management plane.

The symptom is a host that flags a large fraction of its windows on rate while
entropy stays near maximum and dominance stays low. That combination is
distributed legitimate traffic. Removing one such host from a
four target set took the remaining three from roughly a fifth of their windows
flagged to none.

**`--exclude-ips` carves specific addresses back out of a subnet**, so a
gateway sitting inside the range being protected can be
excluded without falling back to an explicit `--victim-ips` list, which
would stop covering any host added to the subnet later. Excluded addresses
never become a target on either capture backend: on the kernel backend they
are matched against a second trie the compiled program checks in addition
to the protected set, so an excluded host's packets are never counted at
all.

If a gateway needs protecting in its own right, separate from any subnet that
catches it, it needs its own baseline, which means its own sensor.

### Measuring the Floors

`scripts/calibrate.py` derives both floors from the sensor's own log. It reads the per window debug lines out of the journal,
keeps only the windows the sensor treated as ordinary (cooldown at zero, so
neither an anomaly nor one of the windows following one), and waits until
every protected host has 1000 of them.

For each host it takes the mean, the trimmed peak rate, the trimmed entropy
trough, and a median absolute deviation as a robust standard deviation. The
recommended floor is the larger of that spread and the value that puts the
boundary just past ordinary traffic:

```
rate floor    = max(robust_sigma(r), (peak_r * (1 + margin) - mean_r) / k)
entropy floor = max(robust_sigma(h), (mean_h - trough_h * (1 - margin)) / k)
```

`k` is read from the sensor's own startup line. The rate uses `--k`. The entropy
scaled `k` applied at runtime only ever widens the boundary, so `--k` is the tightest case and gives the
larger floor.

One set of floors covers every target, so the widest host wins. Erring high
costs sensitivity on the quietest host; erring low flags the busiest one
continuously, which also freezes its baseline. The first is recoverable and
the second is not. The script warns when the per host values differ by more
than a factor of four, because one global value then fits neither.

That warning marked a real limit: the
baselines are per victim but `--rate-sigma-floor` alone is global, so a set
of protected hosts carrying very different volumes could not be fitted by
one number. `--rate-sigma-floor-ratio` (V9) closes this the same way the
ceiling already did, scaling against each target's own mean; see
"Bounds on Sigma" above. The script also recommends the ratio. For each target it computes the
robust rate spread divided by the clean mean rate, takes the lowest of those
across targets, and recommends a ratio `--ratio-margin` below it (default 0.25,
or `FLOD_CALIBRATE_RATIO_MARGIN`; a starting point that has not been proven). The
ratio is capped at 90% of `--ceiling-ratio` (default 0.40, the sensor's
`--rate-sigma-ceiling-ratio`) so the floor stays below the ceiling. It needs at
least 2 targets with enough clean windows; with fewer, or a zero spread, it
prints why no ratio is recommended and leaves the sensor default in place.
`--apply` writes it into `tuning.env` beside the absolute floor, and the
tuning tag changes with it. Limits: the spread comes from one sample of
peacetime traffic in the simulated lab environment, and the lowest spread
among few hosts can be a chance value, so a low ratio there makes the floor
lax and the boundary more sensitive on every host.

```bash
sudo python3 scripts/calibrate.py --auto-debug              # measure, report
sudo python3 scripts/calibrate.py --auto-debug --apply      # measure and save
sudo python3 scripts/calibrate.py --since -6h               # reuse history
sudo python3 scripts/calibrate.py --reset                   # back to defaults
```

The per window samples are logged at debug level only, so `--auto-debug`
raises `RUST_LOG` for the run and lowers it again afterwards. It raises only
the analysis module, not every module, and checks after the restart that the
setting actually reached the service, so a failure is found before the collection
timeout runs out. While no usable sample has arrived the script says which
of the two reasons applies: a host still in warm-up, named with its progress,
or nothing at debug level in the journal at all. `--apply` writes
`/etc/ddos_stage1/tuning.env`, which the unit reads through an optional
`EnvironmentFile` and expands at the end of `ExecStart`. Later flags win, so
a calibration overrides whatever the installer chose without the script
needing to know the interface, the targets, or the capture mode. Deleting the
file returns those values. The file also carries a `FLOD_TUNING_TAG` line,
`cal-` followed by a hash of the calibrated flags, which Stage 2 records in the
training merge ledger (see [Training](training.md#the-merge-ledger-and-merge-warnings)).

The script also reports when a host's traffic has outgrown its learned mean.
`--max-baseline-freeze-windows`, below, now lets the baseline leave that
state on its own after long enough; `--clear-baseline` remains the
immediate way to force it, deleting the persisted file so the sensor
relearns at the current level right away, without waiting out the cap.

### Cooldown

A real anomaly, evaluated against `--k` rather than the tightened boundary
below, opens a cooldown window of `--cooldown-windows` (default 10) windows.
Inside it, `k` is reduced by `--cooldown-k-factor` (default 0.5, floored at
1.0), so a target recovering from a resolved anomaly stays easier to
re-detect than it would under the ordinary boundary.

`--entropy-k-fallback` (default 0.8) is the divisor entropy guided k scaling
uses before a baseline entropy has been learned, i.e. during warm-up.

## Baseline Poisoning Defences

Two complementary mechanisms.

**Freeze on anomaly.** Samples only enter the accumulator when the window is
clean and not in cooldown. During an active or recently resolved anomaly the
baseline stops updating entirely. This is what stops a slow ramp attacker from
dragging "normal" up to include their own flood.

**Recency cap.** Described above. On its own the cap would make the baseline
*more* poisonable, since shorter memory is easier to shift. The freeze is what
makes it safe. A recency cap without the freeze would be a net loss.

On top of both: a ceiling on the mean rate, scaled off the target's own
peacetime reference (`--rate-mean-cap-ratio`, default 5.0x), with
`--rate-mean-cap-floor` (default 10000.0 pps) used before a target has a
peacetime reference yet; rejection of outliers beyond `--outlier-sigma`
(default 5.0) standard deviations; and reversion to the peacetime reference
if the mean drifts more than 50 percent away from it. The reference itself
is an EWMA with weight `--peacetime-ewma-weight` (default 0.001), deliberately far
slower than `--alpha`: it needs to move slower than the mean it guards, or it
cannot distinguish drift from ordinary variation.

**The peacetime reference is seeded from the mean it guards.** It is an
extremely slow average, so it takes on the order of a thousand windows to
converge on its own. Seeding it from a single window instead sets it to
whatever that one moment happened to read, and comparing that against a mean
built from two hundred windows disagrees immediately. The guard then reports
ordinary variation as poisoning and overwrites a correctly learned baseline
with a worse number. Seeded from the mean, the two start in agreement and
diverge only when something actually drifts.

**One narrow exception to the freeze.** A window flagged only on entropy, at a
normal rate, with dominance below `--distributed-dominance`, still updates the
baseline. That combination cannot be a concentrated flood: low entropy means
concentration, and concentration would show as a high dominant ratio.

The exception exists because the freeze and a too tight boundary reinforce each
other. If the boundary sits close to the mean, ordinary windows get flagged,
the baseline stops updating, the standard deviation never grows to reflect real
variation, and the false positives sustain themselves. Every other flagged
window still freezes, so the slow ramp defence is unchanged.

**A bound on how long any freeze may last.** The entropy exception above
only covers one specific, provably safe case. Rate has no equivalent: a
distributed flood is also high rate and low dominance, the same shape as
a target's traffic actually growing, so a window flagged only on rate
still freezes even where the growth is real. Left alone that freeze does
not recover on its own, since the boundary it is measured against can
never move to catch up. `--max-baseline-freeze-windows` (default 400,
roughly double `WARMUP_WINDOWS`) bounds it instead: once a target has
sat frozen for more consecutive windows than this, the current traffic is
accepted as the new baseline regardless of whether it is still being
flagged. This does not weaken detection while frozen. Stage 1 keeps
flagging and reporting every anomalous window to Stage 2 for the whole
freeze, cooldown and the boundary maths included, since only the
learning side pauses. The reporting side that enforcement in Stage 2
depends on keeps running. An attacker gains nothing beyond what a target's own
first warm up already grants: the escape hatch only opens after
sustaining elevated traffic for longer than the configured cap, so one
well-placed window cannot open it.

**The escaping sample also bypasses the outlier check.** A window that
has been pushing against a frozen boundary for the entire cap deviates
from the stale mean and sigma by a large margin almost by definition,
since that gap is the reason the freeze happened at all. The ordinary
`--outlier-sigma` (default 5.0) rejection would otherwise reject this
exact sample for the same reason it deserved to escape the freeze in the
first place, leaving Welford exactly as frozen as before despite the
escape firing. Only a window that is clean specifically because it
escaped a freeze skips the check; a window that was already naturally
clean, or one still frozen, is unaffected.

**V11: a second, usually faster, way out of a freeze.** The cap above is
a backstop: it treats a target that has sustained elevated traffic for
long enough the same regardless of whether that traffic is a gradual
shift or a sustained attack. Each target
also keeps a second Welford accumulator per metric (`--slow-welford-max-n`,
default 2500, five times the fast accumulator's own recency cap, itself
now also an operator flag, `--welford-max-n`, default 500) that
updates every window unconditionally, including while the fast one above
is frozen. When the fast mean sits within `--drift-gap-tolerance` (default
0.15, i.e. 15%) of the slow mean for `--drift-confirm-windows` (default
100) consecutive windows, that counts as a confirmed drift candidate and
the baseline is accepted the same way the freeze-escape cap accepts it,
just sooner. The two signals work in opposite directions by design: an
attack-shaped spike moves the fast mean immediately but barely nudges a
tracker with five times the recency memory, so the gap stays wide and the
drift path never fires; gradual growth narrows it over many real
windows. Nothing here weakens reporting either, for the same
reason as the cap above: only the learning side is affected. Validated
on the gateway VM against `traffic-gen/scenarios/poison_ramp` under
test-only tuning sized to confirm within the test's own runtime: a ramp
to 200+ pps against a ~13 pps baseline stayed frozen for the whole run,
never triggering the drift path, while a separate, much smaller
deviation on another protected host converged and was accepted as drift
within 20 windows.

## Receive Path Loss

A window measured while the sensor was missing packets reads low. Stage 1
measures the loss and uses it in two ways.

The libpcap backend reads `pcap_stats()` about once a second and takes the
packets the kernel dropped before user space read them. The kernel backend
sees every packet at XDP, so its loss is the share of a window's packets
whose source reached neither the source table nor the V13 sketch. A full source
table is summarised by the sketch and is no longer loss, so this figure reads
near zero in a healthy kernel run.

- The window rate is scaled up by `1 / (1 - loss)`, capped by
  `--loss-max-correction` (default 4.0; 1.0 turns the correction off).
- A window losing more than `--loss-quarantine-ratio` (default 0.10; 1.0 turns
  it off) skips the entropy check and does not update the baseline, because a
  thinned sample gives an unreliable entropy and would pull the baseline.

The libpcap loss is read for the whole interface, because a dropped packet is
never parsed and has no source to attribute it to. Every target on that
interface therefore gets the same loss figure, which is an unbiased estimate
of the loss each one saw (the capture filter selects only protected traffic).
`--pcap-buffer-kib` (default 131072) sets the libpcap buffer; a small value
such as 64 forces drops, which is how `scripts/validate_v12_loss.sh` exercises
the libpcap path.

Both defaults are starting points that have not been measured as optimal. The loss share travels
to Stage 2 as `loss_ratio` (wire version 3), appears on the dashboard as
Receive Loss, and is logged per window at debug level as `loss=`. It is not a
classifier feature.

## Source Counting Under a Wide Flood

Source address entropy and the dominant source both come from counting packets
per source, and the source is attacker controlled. Stage 1 counts sources
exactly up to `--max-sources` (per protected host on libpcap, shared on the
kernel backend). Past that, sources go to a Count-Min Sketch with random row
seeds. A source whose sketch estimate reaches `--sketch-promote-packets`
(default 64) and clears the sketch's own collision noise is promoted to an exact
heavy set (1,024 entries), so a dominant source is still found after the table
fills. The remainder is a packet total and an estimate of its distinct sources,
and entropy treats it as spread evenly, the highest entropy that tail could
contribute. The thresholds and widths are starting points that have not been measured as optimal
(`--sketch-width`, `--sketch-promote-packets`). In the simulated lab environment
a flood over a deliberately small table read within 0.01 of the entropy the
exact count gave (see `scripts/validate_v13_sketch.sh`). The design and the map
layout are in [architecture.md](architecture.md).

## Baseline Persistence

**File:** `stage1/src/persistence.rs`

Baselines live in memory, so any restart wipes them and forces a fresh warm up.
The bigger risk is the baseline the restart leaves behind. If the restart happens while an attack is
running, warm up builds "normal" directly out of attack traffic, with no
peacetime reference to anchor it.

**Only clean windows are saved.** The periodic save is triggered from the same
gate that decides whether to feed a sample into the accumulator live. The file
on disk therefore can never be a mid attack snapshot. A crash during a flood
reloads whatever the last good baseline was before it started.

**It does not wait for a clean shutdown.** Saving only on shutdown does nothing
when power is lost. A snapshot every 45 seconds means the worst case is losing
the last 45 seconds of drift, never the whole baseline.

Every write is atomic, a temporary file followed by a rename, so a power loss
mid write leaves the previous complete file intact. A
missing or unparseable file is treated exactly like no prior baseline, which means a fresh
warm up and no crash.

**A one hour TTL.** The recency cap already treats anything
older than a few minutes of continuous traffic as not fully trustworthy.
Reloading a multi hour old baseline would contradict that and risk resurrecting
one from a different point in the daily cycle, an overnight baseline loaded
into a busy afternoon. The default is sized for "the process just restarted", so a baseline from last week is never resumed.

**What is saved:** per protected host, both accumulators, the smoothed rate,
the cooldown counter, and both peacetime references. One JSON file under
`/var/lib`, chosen so it survives a reboot.

## Connection and Flow State (V16)

Volume, entropy and the V7 header features do not see a low rate build up of
connection state: many real sources each holding a connection open with
occasional bytes, a trickle of unfinished TCP handshakes, or single UDP
packets from many sources that each start a new flow. V16 measures six values
per window, per protected host, on both capture backends: `syn_ratio`,
`teardown_ratio`, `flow_count`, `flow_density`, `flow_persistence` and
`flow_long_lived_share`. The design, the memory bound and the wire change are
in [flow-state-scope.md](flow-state-scope.md); each field is in
[ipc.md](ipc.md).

A flow is the source address, source port, destination port and protocol
toward one host. Both backends reduce it to a slot with the same function
(`flow_slot()` in `stage1-common`) and a per start random seed. Stage 1 keeps a
table of `--flow-slots` entries per host (default 16,384) holding each slot's
age in windows and how many windows it has been silent. A silent flow keeps
its age for `--flow-idle-windows` windows (default 20) and then starts over. A
flow counts as long lived from `--flow-long-age-windows` windows (default 30).
All three are starting points, not measured optima.

Limits:

- Slots collide, so `flow_count` is an estimate that levels off near
  `slots * ln(slots)` when active flows approach the slot count. A very wide
  flood reads as a saturated count and not as a larger one.
- Only ingress is seen, so a half open connection shows through the ratios of
  SYN and teardown packets and not through the host's replies.
- Ages are in windows, which close after 0.5 to 1 second, so durations are
  approximate.
- A keep alive slower than the idle tolerance restarts at age 1 each time
  until `--flow-idle-windows` is raised.
- The six values are on the dashboard and in the `--train-csv` capture. The
  deployed models do not read them until they are retrained on captured flow
  data, so V16 part one changes no verdict.
