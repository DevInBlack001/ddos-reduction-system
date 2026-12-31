# Training the Classifier

## Capturing Data

Start the sensor writing every post warm up window to a CSV:

```bash
sudo ddos_stage1 --interface <IFACE> --victim-ips <IP> --label 0 --train-csv <PATH>
```

In this mode every window is written, not only the flagged ones.

Since V16 the file has six more columns between `timestamp` and `label`: `syn_ratio`,
`teardown_ratio`, `flow_count`, `flow_density`, `flow_persistence` and
`flow_long_lived_share` (see [flow-state-scope.md](flow-state-scope.md)). `label` is
always the last column. The sensor does not append to a file whose header
differs from its own: it logs a warning and leaves training off, so start a new file
after an upgrade. The trainers do not read the new columns yet.

Traffic generation is deliberately not prescribed. Use whatever load testing
tools, scripted clients, or packet crafting tools you have. What matters is the
labelling procedure.

### The Clean Rule

Never let transitioning traffic carry a label. Wait for traffic to reach its
target rate before applying the label, and set the label back to 0 before
stopping the traffic.

The label is switched at runtime by writing to the label file:

```bash
echo 1 | sudo tee /run/ddos_stage1/train_label
```

That directory is root owned rather than world writable, which is why the
switch needs `tee` instead of a plain shell redirect.

This rule is easy to violate in an automated capture script without
noticing, not just a manual one. A script that starts an attack
generator, sleeps through a ramp period, and only then sets the label
has already-flowing traffic landing in the CSV for that whole
sleep, still stamped with the previous phase's label. Six sessions in
one V7 capture were caught this way: short (a few hundred rows against
a real session's thousands), an elevated rate that did not match their
label, sitting exactly at a phase boundary. Confirmed by comparing each
one against the correctly-labelled session immediately next to it
in the same capture, not from rate or entropy thresholds alone, since a
distributed flood's entropy can look as high as a legitimate crowd's.
Kept and relabelled to match what the traffic actually was.

**Cleaning a forged source capture.** The spoof sessions
(`lab/campaign/spoof.sh`) start the flood before the label is set, so flood
rows land under label 0, and a failed label write can leave a whole session
without a single label 2 row (session 16 of the 28 Dec capture). The rule that
reproduces the cleaned 27 Dec file exactly (2,009 of 2,009 label 0 rows) is
based on the smoothed rate of each label 0 row:

| Rate of a label 0 row | Action |
|-|-|
| 1000 packets per second or more | Relabel as 2 |
| 100 to 999 packets per second | Drop, it is neither calm nor clearly the flood |
| Under 100 packets per second | Keep as 0 |

The thresholds fit the calm Normal rate of this lab (under 100 packets per
second) and a flood of several thousand. Check them against a capture's own
rate distribution before reusing them on another network. Rows already labelled
2 are kept as they are.

### Capture Sequence

A live label of 255 (`echo 255 | sudo tee /run/ddos_stage1/train_label`) writes no row for
the window. Use it while a generator ramps up and after the label is set back, so the
ramp and the tail never land under label 0. The protocol and flow state campaigns do this.

**Phase 0, peacetime.** Run normal traffic for about four minutes so warm up
completes, then capture about five minutes of steady normal traffic.

**Phase 1, flash crowd.** Start a legitimate surge from many distinct sources.
Wait for full rate, set the label to 1, capture for a few minutes, set it back
to 0, then stop the traffic and wait for the baseline to settle.

**Phase 2a, single source attack.** Start a single source flood at a rate
representative of what you want to defend against. Wait for it to stabilise,
set the label to 2, capture, set it back to 0, stop, wait.

**Phase 2b, distributed attack.** The same as 2a but from many concurrent
sources.

### More Than One Session Per Label

This part is easy to get wrong and it invalidates the evaluation.

A single process run, even one cycling through all four phases, produces only
**one** baseline draw per label, because the baseline lives in memory for the
life of the process, across any number of labels.

Evaluating generalisation needs at least two independent sessions per label.
Kill and restart the sensor, so it warms up fresh, before capturing a second
normal or flash crowd session. Flipping the label on an already running process
is not a second session.

The CSV is opened in append mode, so every new session lands in the same file
and is picked up automatically. The training script detects session boundaries
from the data itself, using a timestamp gap or a label change, regardless of how the
file was written.

### An Archetype Worth Capturing

The four phases above do not produce a **hot source flash crowd**: a legitimate
surge where one participant, a monitoring bot or a NAT gateway or a proxy,
contributes a disproportionate share of otherwise normal traffic. That drives
the dominant source ratio up on a benign sample, which is exactly the confusion
the system needs to learn to resolve.

Keep that source's absolute rate modest, tens of packets per second rather than
hundreds, and shrink the overall crowd instead of pushing one source harder.
Pushing it too hard just reproduces a single source attack signature with a
legitimate label on it, which teaches the model the opposite of what you want.

### Generator Timing Regularity

A scripted load or flood tool paces requests far more evenly than real
clients or a real botnet do. `sigma_r`, the rate's standard deviation, is
computed from window to window variation in the smoothed rate; if every
source sends on a fixed schedule, or a flood tool runs unpaced (`hping3
--flood`, which sends as fast as the machine can, on no
schedule at all), that variation collapses to almost nothing and `sigma_r`
sits at its configured floor for the entire session no matter how much
traffic is flowing. Every row then carries the same value for a feature the
classifier expects to vary, which teaches "this traffic is mechanically
regular", and hides the class signature you actually want captured.

Before capturing Flash Crowd or DDoS sessions, check that whatever is
generating the traffic:

- Paces requests with a randomised wait time or interval, not a fixed one.
- Varies the active source or user count over the session rather than
  holding it flat for the whole capture.
- Runs a flood tool in short, randomised bursts rather than one continuous
  unpaced flood, so the aggregate rate has real amplitude across windows.

A quick way to check before committing a whole session: after a short test
capture, group the CSV by label and look at `sigma_r`'s spread. If it is a
single repeated value for a label, the generator is too regular and the
session is not worth keeping as is.

Confirmed fixed on a recapture in the simulated lab environment: jittered burst timing (randomised
gaps and packet counts, no unpaced flood mode, no full-silence stretch)
produced real `sigma_r` variation across every label rather than a value
pinned at the configured floor.

### Source Pool Variety Across Sessions

`low_and_slow`, `port_fixed_flood`, `fingerprint_chaos`, and
`concentrated_flood` all draw their spoofed sources from the same
`source_ips.txt` the lab scripts write on the attacker host. That pool used
to be generated as a fixed, ordered sequence (`198.51.100.1` through
`.120`) every single run, and `fingerprint_chaos`/`concentrated_flood` then
always took the *first* few addresses from it, a fixed slice. Two campaigns run back to back, or a campaign repeated later,
therefore attacked from literally the same addresses in literally the same
order every time: no variety for the model to generalise across, the same
shape of generator regularity the rate-pacing problem above already
covers, just for the address dimension instead of the timing one.

Fixed on both ends: the pool is now written as a random 120-address
subset of the full `.1`-`.254` range, shuffled, so its membership and
order differ every run (`seq 1 254 | shuf | head -120`), and
`fingerprint_chaos`/`concentrated_flood` pick their smaller working subset
with `shuf -n` from whatever pool they are handed. `low_and_slow` and `port_fixed_flood` already used the whole
pool, so the pool-generation fix alone gives them a different source set
per run without any change to the scripts themselves.

Every rate, duration, pps, and burst-shape argument `run_campaign.sh` passes
to a scenario is now drawn from a random range (`rand_range`) or jittered
around its intended sweep point (`jitter`).
No two sessions, and no two runs of the campaign, should produce the same
traffic fingerprint.

### Structural-Signal Scenarios

`run_campaign.sh` repeats three scenarios specifically to give a feature
other than rate real separating power, because the original six-scenario
set left `entropy`, `ttl_variance`, and `fingerprint_diversity` with
almost no importance: most DDoS scenarios spoof broadly across the source
pool to raise entropy, which is realistic for one attack family but
leaves no scenario where low entropy itself is the signal, and TTL is
only randomized by two of the six.

- `concentrated_flood`: a handful of fixed, unspoofed sources at flood
  rate, the classic shape entropy exists to catch, since every other DDoS
  scenario in this set deliberately raises entropy instead. Swept across
  1, 2, and 3 fixed sources.
- `low_and_slow` and `port_fixed_flood`: already randomize TTL per packet;
  repeating them across the same pps sweep gives `ttl_variance` more
  representation in the DDoS class average than one session each would.
- `fingerprint_chaos`: randomizes TCP window size and source port per
  connection, the one scenario `fingerprint_diversity` can actually learn
  from. Repeated across a pps sweep for the same reason.

`run_campaign.sh` itself is a thin orchestrator: it sources
`campaign/common.sh` for the shared SSH wrappers, fixture setup/teardown,
Stage 1 control, and the `rand_range`/`jitter` helpers, then
`campaign/normal.sh`, `campaign/flash_crowd.sh`, and `campaign/ddos.sh`,
one file per label, each defining its own session function and its own
`run_<label>_sessions` entry point. Adding or tuning a scenario means
editing one of those three files, not scrolling through everything else
the campaign does.

The campaign runs 18 sessions per label, not just 18 for DDoS: the point
is for the model to learn the nature of a class, not memorize however
many examples one class happened to get, so Normal and Flash Crowd get
the same count. `normal_mix`'s four profiles each jitter their client
count and pacing within the scenario script itself, and pick a random
subset of the address pool, so cycling
through the same profile 18 times still produces 18 different sessions. `nat_crowd_dense` had the same
front-of-pool slicing bug the DDoS scenarios did; fixed the same way,
with `shuf -n`.

Legitimate traffic's own `proto_ratio` used to read a flat 1.000 for every
Flash Crowd and Normal row, since every client request was HTTP. `normal_mix`
and `nat_crowd` now send an occasional UDP datagram (about 15% of requests)
alongside the usual HTTP, so `proto_ratio` shows real variance on the
benign classes instead of looking artificially cleaner than DDoS traffic
on that feature alone.

**These scenario fixes did not actually solve the problem they were
written for.** Confirmed with the permutation check above, on v3
(2026-12-10): on sessions the model never trained on, only the rate
family (`ewma_rate`, `dominant_rate`, `delta_rate`, `mean_r`) shows real
importance. `entropy`, `proto_ratio`, `ttl_variance`,
`fingerprint_diversity`, and `source_port_entropy` all read at or near
zero, several of them slightly negative, meaning the model had learned
something about those features' values specific to the training
sessions that does not transfer. Those features may still carry signal. The impurity-based importances in the Feature Importances print
above looked better (rate family down to ~67% combined from ~71-73%)
precisely because that measure is blind to this: it credits a feature
for reducing impurity within the sessions it was fit on, whether or not
that reduction holds up on a session it has never seen.

The likely cause: `concentrated_flood`, `fingerprint_chaos`, and the
rest still let rate and structure move together within a session rather
than apart. A concentrated flood session is both low entropy and high
rate; a fingerprint-chaos session is both high fingerprint diversity and
high rate. A tree can get the right answer from rate alone without ever
needing the structural feature, because the two are correlated across
whole sessions, not just within one. Closing this needs scenarios where
rate and structure are deliberately decoupled: a low-rate DDoS that is
still low-diversity (a slow concentrated flood), a high-rate legitimate
burst that is still high-diversity (a real flash-crowd shape with many
distinct sources, varied TTLs and ports), so a split on rate alone stops
being sufficient to separate the classes.

**Rate-dropped ablation, confirmed 2026-12-10, before writing either new
scenario below.** Fit the same RandomForest on the same session-held-out
split the permutation check uses, with the entire rate family
(`ewma_rate`, `dominant_rate`, `delta_rate`, `mean_r`, `sigma_r`) removed
from the feature list. Held-out accuracy drops from 0.901 (full feature
set) to 0.749, confirming rate really is doing most of the work. But the
structural features are not dead weight on their own: with rate gone,
`dominant_ip_ratio` (0.195), `source_port_entropy` (0.131),
`proto_ratio` (0.059), and `entropy` (0.048) all show real, positive
permutation importance, meaning they do generalize when the tree is
forced to use them. `ttl_variance` (0.006) and `fingerprint_diversity`
(0.0006) stay weak even with rate removed, which points at those two
specifically needing new scenarios of their own, separate from rate competing them out.

**Two new scenarios, written 2026-12-10, deliberately decoupling rate
from structure, beyond randomizing each session's shape
further:**

- `concentrated_low_rate` (DDoS): the same shape as `concentrated_flood`,
  1-3 fixed, unspoofed sources, no address rotation, so entropy stays
  low and dominance stays high, but paced with hping3's `-i u<interval>`
  to a configurable low packets-per-source rate instead of `--flood`, so
  the session's total rate overlaps Normal/Flash Crowd's own range
  and stays out of DDoS's. Wired into `lab/campaign/ddos.sh` as
  sessions 17-18, replacing two of the three `concentrated_flood` repeats
  (session 16 keeps the original high-rate shape for contrast).
- `wide_crowd_surge` (Flash Crowd): the opposite pairing from
  `nat_crowd_dense`. `nat_crowd_dense` pushes rate up by narrowing to 2
  NAT addresses, deliberately pairing high rate with low entropy and
  high dominance. `wide_crowd_surge` pushes rate up the same way (dense
  concurrent clients, a short sleep) while spreading across most or all
  of the real address pool, so rate climbs into
  DDoS territory without entropy or dominance following it. Wired into
  `lab/campaign/flash_crowd.sh`: every 6th session (3 of 18) now uses it
  in place of what would have been another `nat_crowd_dense` session.

**`ttl_variance` and `fingerprint_diversity`'s real problem, found
2026-12-10 by checking the actual value distributions: both read exactly zero for
the large majority of rows in every class, DDoS included, a problem
independent of rate.** `ttl_variance` was only ever randomized by two of
the eight DDoS scenarios (`low_and_slow`, `port_fixed_flood`), so most
DDoS sessions had no TTL diversity to offer at all, identical to
Normal/Flash Crowd in that respect. Fixed: every DDoS scenario now
randomizes TTL per packet or per source
(`attack_mp`, `pulse_flood`, `proto_shift`, `concentrated_flood`,
`concentrated_low_rate`), up from two of them.

`fingerprint_diversity`'s ceiling was narrower still, and no number of
extra sessions could have fixed it. `fingerprint_bucket`
(`stage1/src/capture.rs`) is 4 bits of TCP option presence
(MSS/window-scale/SACK/timestamp) plus 2 bits of window-size range, 64
buckets total. Checked directly against the attacker host's real
`hping3` build (`hping3 --help`, 2026-12-10): it has no flag for MSS,
window-scale, or SACK, only `-w` (window) and `--tcp-timestamp`. Every
scenario before this fix varied window size at most, reaching only 3-4
of the 64 buckets; `--tcp-timestamp` was never used at all. Confirmed
live on the gateway's own capture (`tcpdump`) that `--tcp-timestamp`
actually adds the option to the wire, not just to `--help` text.
`fingerprint_chaos` now toggles it randomly alongside window size,
reaching up to 8 of 64 buckets instead of 3-4, still well short of the
full table: a real limitation of this tool, and it remains open.

**A third new scenario, `slowloris`, written 2026-12-10 for a different
reason: every other DDoS scenario in this set is a spoofed Layer 4
flood built on `hping3`, so a classifier could be learning "no TCP
options and a crafted window" as what low entropy looks like. The point is low entropy itself.** `slowloris` is a real Layer 7 slow-headers
attack: real, fully-handshaked TCP connections (spoofing can't receive
a response, so this attack family needs this host's own one real
address by construction), a partial HTTP request line sent immediately,
then one more harmless header line dripped every 10-15s per connection,
the completing blank line never sent, for the whole session. Same
direction as `concentrated_flood`/`concentrated_low_rate` (lowest
entropy, highest dominance), via completely different packet mechanics.
No external tool: checked directly on the attacker host first (Alpine,
no internet access, confirmed 2026-12-10 via `curl`/`apk search` against
the real CDN both timing out), neither `slowhttptest` nor `slowloris.py`
nor `scapy` is installed and none can be, so this uses only Python's
standard library `socket` module. Sanity-tested against a throwaway
local listener before wiring it in: opened exactly the requested
connection count, server accepted all of them, both sides exited
cleanly on duration. Wired into `lab/campaign/ddos.sh` as session 7,
replacing one of the three `low_and_slow` repeats (now two), since TTL
diversity no longer depends on that scenario alone.

The campaign was recaptured with all of this in place and merged (v6, 11 Dec
2026, and the sets after it). The permutation check on the v11 set (135,309 rows, portable
features, RandomForest at depth 10, 262 held out sessions, run 28 Dec 2026) shows what moved.
Held out accuracy is 0.903. `ttl_variance` is now a working feature: shuffling it costs
0.042 accuracy, level with `source_port_entropy` (0.041) and ahead of `proto_ratio` (0.040).
`fingerprint_diversity` did not move: shuffling it costs 0.0005, so it still adds almost
nothing, which fits the generators reaching only a few of the 64 buckets (see above).
`rate_ratio` leads at 0.185, then `dominant_ip_ratio` (0.090) and `entropy_z` (0.086).

## Training

```bash
scripts/train.sh
```

Prompts for the training CSV and which model, or models, to train, then
dispatches to `train.py` for the RandomForest, `train_isolation_forest.py`
for the Isolation Forest, or both. Both models are always trained on the
same cleaned CSV, so they see the same shape of data. Either script can
still be run directly, `cd stage2 && python3 train.py`, when only one model
needs retraining.

**Where the trained model actually lands depends on what it finds.** A
host set up by `scripts/install.sh` runs Stage 2 from a root owned
`/opt/flod/stage2`, loading its models from `/var/lib/flod`. See [Security](security.md). `scripts/train.sh` detects that
install and writes there instead, which needs `sudo` since that directory
is root only, exactly like updating what a root process will load
should. Run it plainly, without a detected install, and it
trains into the checkout as before, no `sudo` needed, matching a
development setup. Running `train.py`/`train_isolation_forest.py`
directly follows the same rule: both honour `MODEL_PATH`/`IF_MODEL_PATH`
environment variables, which `scripts/train.sh` sets when it detects an
install.

The RandomForest script drops rows containing NaN or infinity, computes the
three derived features, and detects capture sessions.

It prints a per class feature range overlap check so you can see whether your
captured classes actually overlap in rate, entropy, and concentration space.
Classes that do not overlap are trivially separable, and a model trained on
them will score well while learning nothing useful.

### Two Separate Outputs

**Leave one session out evaluation.** For every session whose label has at
least two sessions, that session is held out entirely, a temporary model is
trained on all the others, and predictions on the held out session are
collected. Results from every fold combine into one report and confusion
matrix.

Sessions whose label has only one session are skipped with a note. Holding out
a class's only session leaves zero training examples of it, which is a coverage
gap, and the test it gives is unfair.

This exists because a random or percentage split leaks. Consecutive windows
share baseline state, so a model can memorise a session's fingerprint instead
of generalising, and will report a hollow perfect score.

**The deployed model.** Trained separately on all available sessions,
balanced by upsampling, and saved as the file Stage 2 loads. The evaluation
above never produces the shipped model.

**Tree depth (and, for the second model below, `max_leaf_nodes`) is swept
across a candidate range and picked from the LOSO results above, not
fixed.** The right value depends on how many independent sessions the
current CSV actually has per class, not a number tuned once on a
different capture set. The winner is the *simplest* candidate within
`ACCURACY_TOLERANCE` (0.005, a starting point that has not been proven) of the
best LOSO accuracy seen across the whole sweep. An unconstrained "pick the max" criterion has no
penalty for complexity, so a fraction of a point of difference, often
noise from a small held-out fold, used to be enough to select a needlessly
deep tree. Both `train.py` and `train_second_model.py` print every
candidate's accuracy and which one was selected and why, each time they
run.

### Reading the Result

Read the confusion matrix. The numbers that matter
for this project's central claim are attack recall and precision, and the cell
counting true flash crowds predicted as attacks. That cell is the one that
represents blocking a legitimate crowd.

### Permutation Importance, a Third Output

**File:** `stage2/permutation_check.py`, shared by `train.py` and
`train_second_model.py`, run automatically as the last step before either
script saves its deployed model.

`feature_importances_` (the "Feature Importances" print above) measures how
much a feature reduced impurity while the tree was being built, on the same
data it was built from. That number can be high for a feature the model
does not actually need on new data, if the feature happens to produce a
clean split early on sessions it has already seen. Permutation importance
asks a different question that holds up on unseen data: on sessions the
model never trained on, how much does the model's accuracy drop if that
one column's
values are shuffled, breaking its real relationship to the label while
every other column stays intact? A feature the model actually depends on
shows a real drop. A feature it only looked like it needed, because of a
pattern specific to the training sessions, shows a drop near zero, or even
a small negative one, shuffling it can occasionally help, which is itself
the tell that the model had learned something about that feature's
training-session values that does not generalize.

The split underneath this check is session level, not row level, for the
same reason the LOSO evaluation above is: rows from one session share a
baseline and sit next to each other in time, so a row level split leaks a
session's own fingerprint into both halves. Confirmed once by hand on the
v3 dataset before this was wired in: a row level split read 0.996 held out
accuracy, a session level split on the same data read 0.901, and the row
level split's permutation ranking called several structural features
useful that the session level split then showed as zero or negative.

**Which sessions are held out is stratified by row count.** Picking a fixed number of sessions per label and ignoring how
long each one ran let the actual held-out row share swing by
`random_state` alone, with no change to `test_fraction` at all. Caught on
the generalized-training branch's v6 dataset, where Flash Crowd has only
about 124 sessions of very uneven length: two seeds at the same nominal
`test_fraction=0.35` held out 17,199 rows from one seed's draw and 7,876
from the other's, from the same 269-session count, which moved held-out
accuracy by 0.05 and the combined structural permutation importance
(`source_port_entropy` + `ttl_variance` + `fingerprint_diversity` +
`dominant_ip_ratio`) by more than 2x on its own, seed noise rather than a
real reading on either model. `session_holdout_permutation_check` now
targets each label's total row count directly: for every label it runs
200 random orderings of that label's sessions, greedily fills a held-out
bucket in each ordering up to `test_fraction` of that label's rows, and
keeps whichever ordering's bucket landed closest, falling back to
dropping the smallest held-out session, so a label is never
fully held out. Verified against the same two seeds that exposed the
swing: held-out row counts now match to the row, per label, regardless of
seed (RandomForest's structural importance sum then reads 0.142 vs. 0.146
across the two seeds, down from 0.135 vs. 0.066), and both models' held-out
accuracy swing roughly halved. A residual gap remains for
HistGradientBoosting specifically (0.176 vs. 0.133 across the same two
seeds), meaning its importance reading still depends on *which* sessions
land in the test set, not only how many rows they carry; worth a second
seed before trusting a single GB permutation-check run.

This check fits its own fresh, separate model with the same hyperparameters
as the one about to be saved, since the deployed model has already seen
every session by the time it exists, and cannot be used for this without
leaking. It is a report that gates nothing: both training scripts still save
their deployed model afterward regardless of what this prints. Deciding
whether a ranking it shows is acceptable to ship is a human call, the same
way reading the confusion matrix already is.

## The Isolation Forest

**File:** `stage2/train_isolation_forest.py`

A second, independent model, trained on the same cleaned CSV `train.py`
uses. It is unsupervised: it is fitted on the Normal and Flash Crowd rows
only, and the DDoS rows are never fitted. The question it answers is whether
a window looks like ordinary traffic, which lets it flag an attack shaped differently from anything captured, one
the RandomForest has no guaranteed reason to recognise.

**Why benign rows only.** Fitted on all three labels pooled, DDoS is a
common mode of the fitted data and stops being an outlier. On the portable
feature set, Leave One Session Out gave a held out DDoS recall of 29.4% for
the pooled fit. Log compressing the tails (32.2%) and adding relative deltas
(24.8%) did not help. Fitting on benign rows only gave 60.0% recall at
`contamination` 0.05 (precision 77.1%, benign flag rate 6.0%, Flash Crowd
1.6%), and 34.0% recall at 0.02 (precision 85.5%, benign flag rate 1.9%).
These figures come from the simulated lab environment, 24 Dec 2026.

**No manual `contamination` value.** `contamination` sets what fraction of
the fitted rows the forest treats as outliers. It is swept automatically
(0.01 to 0.1) and scored on sessions held out of each fit (five folds
grouped by session, each fold fitted on the benign rows of its training
sessions), so the rates describe traffic the forest has not seen. The DDoS
outlier rate climbs the whole way through the range, because a larger
`contamination` flags more of everything, so the raw score has no peak.
Picking the largest score would land on the edge of the range and flag too
much ordinary traffic as `Anomalous`.

The fix caps the held out benign outlier rate (`BENIGN_OUTLIER_RATE_CAP`,
default 0.05, a starting point that has not been proven) and selects the
highest separating candidate under it, falling back to the least noisy
candidate if every one exceeds the cap.

### Reading the Result

The sweep prints the held out DDoS and benign outlier rates for each
candidate. After fitting, the script prints the outlier rate by label on the
training rows as a sanity check. The benign labels were fitted, so their rate
there is in sample. A DDoS outlier rate meaningfully above the benign rate is
the useful signal. Both near zero means `contamination` is too small to be
useful, and both near 100% means it is too large to be selective.

## Both Models at Runtime

Both `.joblib` files load at startup and run every window, independently of each other. See
[enforcement.md](enforcement.md#classification) for how the two verdicts
combine into the `Anomalous` state.

## Reviewing Anomalous Traffic

**File:** `stage2/config.py`, `stage2/ipc_receiver.py`

An `Anomalous` verdict is a flag. It means the Isolation Forest
found a window unlike anything in the training set. What the window
actually is remains open: a new attack shape, a legitimate pattern the Normal or Flash
Crowd sessions never captured, or something else entirely. Deciding which
of those it was needs a person to look at it, the same way any other
labelling decision in this document does. Feeding a flagged window straight
back into `train.py` without that step would train the RandomForest on an
unverified guess, and worse, gives anyone who can shape traffic that gets
flagged a way to influence what the model later learns is acceptable.

Every window the Isolation Forest flags is appended to
`anomalous_capture.csv` in the state directory, created on the first flagged
window. The state directory is `stage2/` in a checkout and `/var/lib/flod` in an
installed host, and `FLOD_STATE_DIR` overrides both. Its
columns are:

```
entropy,ewma_rate,mean_h,mean_r,sigma_h,sigma_r,proto_ratio,dominant_ip_ratio,
source_port_entropy,ttl_variance,fingerprint_diversity,timestamp,
victim_ip,if_score,rf_verdict,label
```

`label` is the last column, always written blank. Nothing fills it in
automatically. A file written by an earlier release has the three context
columns after `label`: Stage 2 reorders it on the next append, and the
reviewing tools read columns by name. Three
columns carry context for the review itself, not for training:
`victim_ip`, the protected host; `if_score`, the Isolation Forest's own
anomaly score for that window, more negative is more unlike training; and
`rf_verdict`, what the RandomForest called it before the Isolation Forest
overrode the display label.

To use it: look at what each flagged window actually was, whatever logs,
traffic captures, or dashboard history are available for that time and
victim. Fill in `0`, `1`, or `2` for any row whose real class you can
determine. Drop `victim_ip`, `if_score`, and `rf_verdict`, and the row is
now a normal training row, appendable to `training.csv` the same way a new
capture session is, following [More Than One Session Per
Label](#more-than-one-session-per-label) above: a handful of individually
reviewed rows is too few to form a session, but it is
real ground truth about a gap the current training data has, which is
exactly what should shape what to capture on purpose next.

## Confidence Gated Automatic Labeling

**File:** `stage2/auto_label.py`

Manual review does not scale with capture volume, and most flagged or
cold-start windows are actually clear-cut, since a second opinion would
call them the same thing a person would. This automates the easy majority
of that review while leaving the same manual path above for whatever it
cannot confidently resolve.

Three capture files feed it, all in the state directory. `pretraining_capture.csv` holds
windows captured before any RandomForest model existed at all, the
cold-start case: no model ran at capture time, so there is no verdict to
reconsider, only the thirteen base feature columns. `anomalous_capture.csv`
is the same file [Reviewing Anomalous Traffic](#reviewing-anomalous-traffic)
above describes, reused here, with its three
context columns (`victim_ip`, `if_score`, `rf_verdict`) carried along but
never written into the staged output. `ddos_capture.csv` holds
windows the RandomForest already confidently calls DDoS, the same
thirteen base columns as `pretraining_capture.csv`, no context columns
since there is no Isolation Forest verdict attached to a DDoS window.

`auto_label.py` runs periodically, via the `ddos-stage2-auto-label.timer`
systemd timer, separate from the long running Stage 2
service, so a stuck or slow run cannot affect classification or
enforcement. On each run it re-scores every eligible row in all three
files against the RandomForest and a second, independently trained model
(see [The Second Model](#the-second-model) below), and stages a row into
`auto_labeled_capture.csv` (state directory) only when:

- Both models pick the same class.
- Both are confident in it, at or above `AUTO_LABEL_CONFIDENCE_THRESHOLD`.
- Both were trained after the row was captured.

All three capture files are bounded to prevent unbounded growth: by row
count via `AUTO_LABEL_MAX_QUEUE_ROWS` when `auto_label.py` trims them on
each run, and by total file size via `PRETRAINING_MAX_BYTES` at write
time in `ipc_receiver.py`, so the files stay within operator configured
limits.

The freshness check is the core safeguard, not a secondary one. Re-scoring
a row with the same model that already has a blind spot for it, or with a
second model trained before that blind spot existed, just reproduces the
same mistake with new-found confidence. A row only clears this check once
it has actually been re-evaluated by models that postdate it. A row that
does not clear all three conditions is left exactly where it is, for the
next run or for a human, the same as an unresolved row already works
today.

Staged rows land in `auto_labeled_capture.csv` before anything reaches
`training.csv`. The columns match `training.csv`'s own order, the same
thirteen columns [Reviewing Anomalous Traffic](#reviewing-anomalous-traffic)
above lists. Merge it in the same way a manually reviewed row is merged
above, appendable to `training.csv` following [More Than One Session Per
Label](#more-than-one-session-per-label): staged rows join the training set only once an operator decides to
fold them in.

**A third file, `ddos_capture.csv`, is how DDoS gets in.**
`anomalous_capture.csv` is only ever written when the Isolation Forest
is consulted, which only happens when the RandomForest already called
the window Normal or Flash Crowd; a window it calls DDoS never reaches
that check, and `pretraining_capture.csv` only fills before any
RandomForest exists on a deployment, closed for good once one has been
trained. Neither ever carried a DDoS row. `ddos_capture.csv` closes
that gap directly: `ipc_receiver.py` writes a window here whenever the
RandomForest confidently calls it DDoS, the same 13 base columns as
the other two files, no Isolation Forest context column since DDoS
never reaches that check. `auto_label.py` processes it exactly like
the other two, same dual-model agreement, same confidence threshold,
same freshness check, before any of it reaches `training.csv`. See
[lessons-learned.md](lessons-learned.md#a-capture-path-that-only-fed-two-of-three-classes)
for the full history of the gap this closed.

### Reviewing From the Dashboard

The Auto Label page does the same review, from a browser instead of the
terminal. A completed run with rows to review shows up as a timestamped
entry there, and on the sidebar as a badge everywhere else in the
console. Merge appends every staged row into `TRAINING_CSV_PATH`
(unset by default, the same environment variable `install.sh`/
`update.sh`'s `--training-csv` flag sets for the retrain timer, so one
choice covers both); Discard clears the staged file without merging
any of it. Both act on the whole staged file at once. Reviewing one alert and reviewing all of them is
the same action, since every pending run points at the same shared
queue.

The Feature correlation card on the same page shows the Pearson correlation of
every feature pair in `TRAINING_CSV_PATH`, for all rows or one label, so a
feature that adds nothing beyond another is visible before a retrain.

Trim DDoS to cap lowers the DDoS rows to the smaller of the Normal and Flash
Crowd counts by dropping whole sessions, the ones most like another DDoS session
first, so an unusual attack shape is the last to go. It never drops the last
session. The button first shows what it would drop and asks for confirmation, and a
dated backup of the file is written beside it before anything changes.
`scripts/trim_ddos_class.py` does the same from a terminal, with `--dry-run`.

The staged rows are shown 500 to a page, with Previous and Next buttons
under the table and a "Rows 1 to 500 of N" line. Paging changes only
what is displayed. Merge and Discard still apply to every staged row.

![The Auto Label review page, staged rows from a completed confidence-gated run, showing every feature column and the class each row was assigned](images/auto-labelled.png)

![The same page scrolled to the bottom of the staged table, showing the row count and that Merge or Discard applies to the whole file, including rows on pages not currently shown](images/auto-labelled-1.png)

![The browser's own confirmation prompt before a merge, since appending into the training CSV cannot be undone from the page itself](images/merging.png)

![The page immediately after a merge: 9,538 rows appended into the training CSV, the staged queue now empty](images/merged.png)

### Degenerate Windows Are Never Auto-Labeled

A run against the lab gateway's captured data auto-labeled 32,597 rows on
its first unattended pass, agreement and confidence both satisfied. Cross
referencing the labeled rows against the training set found that 32,595
of them carried `entropy`, `proto_ratio`, `dominant_ip_ratio`,
`source_port_entropy`, `ttl_variance`, and `fingerprint_diversity` all
exactly `0.0`, a zero-traffic window with no real observation of
any class. That same all-zero pattern occurs across every label in the
training set, Normal, Flash Crowd, and DDoS alike, so two models
agreeing on it reflects a gap shared by both models' training data, and it carries no
real signal.

`is_row_degenerate()` checks those six fields before either model scores a
row, and a row where all six read `0.0` is left exactly where it is, the
same as an unresolved row, regardless of what confidence or agreement the
models would otherwise report. Rate-based fields (`ewma_rate`, `mean_r`,
`sigma_r`, `mean_h`, `sigma_h`) are deliberately excluded from this check:
an idle window can still carry a real rate reading, and this guard exists
to catch the absence of traffic-shape signal, whatever the rate.

### Periodic Retraining

**Files:** `ddos-stage2-retrain.service`, `ddos-stage2-retrain.timer`

The freshness safeguard above means a model that never changes eventually
blocks auto-labeling permanently: every captured row is older than an
unretrained model and never younger. `--training-csv <path>` on
`install.sh` or `update.sh` installs a systemd timer that retrains all
three models, RandomForest, Isolation Forest, and the second model,
together against the same CSV, on a configurable interval
(`--retrain-interval`, default `7d`), so the RF and second model's
mtimes move together and the freshness check has something to clear. No
default path is guessed: there is no CSV every deployment should
retrain against, so the timer is only installed when an operator names
one explicitly. It runs at the same low priority as the labeling timer
(`Nice=10`, `CPUWeight=20`, `IOSchedulingClass=idle`), since a weekly
retrain job takes meaningfully longer under that throttling than an
unthrottled manual run, a deliberate tradeoff so it cannot contend with
live enforcement during a real flood.

The Isolation Forest is included for a different reason than the
freshness safeguard: it does not gate on freshness at all, but a model
whose contamination rate and decision boundary were selected against an
old capture keeps scoring new live traffic against that stale boundary
indefinitely otherwise. A functional test on the lab gateway found
exactly this: benign generated traffic against a months-old Isolation
Forest read as `Anomalous` on effectively every logged window. Retraining
it on the same schedule and the same CSV as the other two models keeps
its boundary current without adding a second operator-facing setting.

### The Second Model

**File:** `stage2/train_second_model.py`

A `HistGradientBoostingClassifier`, fit on the same cleaned feature set
`train.py` uses, all three labels, supervised. Deliberately a different
learning process from the RandomForest, boosting builds its trees
sequentially correcting the previous trees' errors, while the RandomForest's trees are bagged and grown independently, so agreement between
the two is a real second opinion from a different process.

Train it with:

```bash
scripts/train.sh -w sm
```

or `-w all` to train the RandomForest, Isolation Forest, and second model
together. Like the other two models, `scripts/train.sh` detects a
installed host and writes to `/var/lib/flod` with `sudo` in that
case, the checkout otherwise, per [Training](#training) above.

## Retraining and Promotion

Each training script saves through `stage2/model_registry.py`. The model is
written to a temporary file and renamed into place, the previous model is
kept as `<model>.prev`, and `<model>.meta.json` records when it was trained,
the row count, the chosen hyperparameter and the figures the gate used.
`rollback()` in that module restores the `.prev` file. This applies to all
three models: the RandomForest, the second model and the Isolation Forest.

The retrain timer runs `retrain_check.py` first (systemd `ExecCondition`). It
lets the run proceed when the training CSV holds at least
`FLOD_RETRAIN_MIN_NEW_ROWS` rows (default 500) beyond the count recorded for
the deployed RandomForest, or when no record exists. Any error in the check
lets the run proceed.

The RandomForest and the second model are promoted only when their session
held out accuracy is at least `FLOD_GATE_FLOOR` (default 0.90) and within
`FLOD_GATE_TOLERANCE` (default 0.02) of the deployed model's recorded figure.
A rejected candidate is discarded and the deployed model and its metadata stay
as they were. `FLOD_SKIP_GATE=1` disables the gate for one run. Both defaults
are starting points. The two accuracies come from different training sets
whenever the set has grown, so the comparison is a coarse guard.

The Isolation Forest has no accuracy, so it is gated on the two outlier rates
measured on the training set. A candidate is rejected when its benign outlier
rate exceeds `FLOD_GATE_BENIGN_CAP` (default 0.05, the same cap the
contamination sweep uses), or when its DDoS outlier rate falls more than
`FLOD_GATE_OUTLIER_TOLERANCE` (default 0.10) below the deployed model's
recorded figure. The first check matters because the sweep falls back to the
least noisy candidate when none stays under the cap, and that candidate would
otherwise replace a better deployed model.

When no model is deployed yet, every candidate is accepted, so a fresh install
always gets its first model. The swept hyperparameter (depth, leaf count or
contamination) is cached only after the candidate is promoted, so a rejected
candidate leaves nothing behind for the next run to reuse.

A cached value skips the sweep. The run still scores that one value with the
session held out evaluation before it fits the final model, so its time is
that of a single sweep candidate. In the simulated lab environment, on 771
sessions, a RandomForest retrain took 6h26m for the full 11 depth sweep and
59 minutes with the cached depth of 10. The second model took 4h30m for its
sweep and 13 minutes with a cached leaf count of 7. The Isolation Forest
sweep took seconds both ways.

Since 1.13.0 that scoring uses a sample of the held out sessions, which
brought the RandomForest run to 6 minutes 30 seconds on the same 771
sessions with a 100 session cap. The sample is now a share of each label's
sessions, `FLOD_LOSO_FOLD_FRACTION` (default 0.5, 1 for all, or
`scripts/train.sh --fold-fraction`), drawn at random on every run. The run
prints its seed, and `FLOD_LOSO_SEED` repeats a draw. `FLOD_LOSO_MAX_FOLDS`
stays as an optional ceiling (0, the default, means none). Its accuracy differs from the full evaluation by a few points (on the
lab set one sample gave 0.937 and another 0.888 against 0.916 for all 771
sessions), so the gate does not decide on a sampled figure that lies within
`FLOD_GATE_SAMPLE_MARGIN` (default 0.04, a starting point) of the floor or of
the deployed accuracy less the tolerance. In that case the run scores the
remaining held out sessions as well and gates on the full figure, which costs
the full evaluation time only when the sample is borderline. A figure clear of
both thresholds decides on the sample. The gate itself applies no margin.

### The merge ledger and merge warnings

Every merge from the Auto Label page appends an entry to
`<training csv>.ledger.json`: the time, row count per label, the first and last
row timestamp, the `sigma_h` and `sigma_r` medians, the tuning tag, and how
many rows an operator labelled by hand. The CSV keeps its 13 column format.

The tuning tag labels the sigma floor regime the rows were captured under.
`scripts/calibrate.py` writes `FLOD_TUNING_TAG=cal-<hash>` into
`/etc/ddos_stage1/tuning.env`, where the hash changes whenever the calibrated
flags change. `install.sh` and `update.sh` accept `--tuning-tag <NAME>` (letters,
digits, `.`, `_` and `-`, up to 40 characters) for a regime set by hand; it is
written into the Stage 2 unit as `FLOD_TUNING_TAG`. A tag in the tuning file
takes precedence over the unit's, because the file follows the sensor's live
tuning. With neither, the tag is empty.

The merge response and the log carry three warnings:

- **Tuning tag:** the tag now in force differs from the one on the previous
  merge. Silent when either side has no tag.
- **Regime:** the batch's `sigma_h` or `sigma_r` median differs from the
  existing set's by more than `FLOD_REGIME_TOLERANCE` (default 0.5, relative).
  Skipped while the set holds fewer than 100 rows. This is the check for the
  floor mismatch described below.
- **Class share:** a class would fall under `FLOD_MIN_CLASS_SHARE` (default
  0.15) of the set.

All three are warnings and the merge still happens. The two numeric defaults
are starting points. The Auto Label page shows the warnings under the merge
buttons.

#### Provenance and poisoning screens

Each ledger entry also records a SHA-256 of the merged rows (`batch_sha256`),
the sensor version, the label source, the reviewer (empty until the dashboard
asks for one), whether the merge was forced, and the names of any screen
findings.

A staged batch is a candidate. Before it joins the trusted set it passes three
screens (`stage2/training_screens.py`):

- **Label conflict (reject):** more than `FLOD_SCREEN_MAX_CONFLICT_SHARE`
  (default 0.05) of the batch repeats the feature values of a trusted row that
  carries a different label.
- **Label disagreement (reject):** a small forest trained on the trusted set
  contradicts more than `FLOD_SCREEN_MAX_DISAGREEMENT` (default 0.5) of the
  batch's labels. Skipped below 200 trusted rows or 20 batch rows. On the lab
  set, held out sessions disagreed on 32 to 35 percent of labels, and a batch
  with Normal and DDoS swapped on 72 to 77 percent, so the default sits between
  them. It is a starting point that has not been proven.
- **Distribution drift (warning):** at least `FLOD_SCREEN_DRIFT_MIN_COLUMNS`
  (default 5) of the 11 features have a batch median more than
  `FLOD_SCREEN_DRIFT_Z` (default 3) robust deviations from the trusted median.
  The deviation is the interquartile range over 1.349, floored at a tenth of the
  median so a feature that is constant in the trusted set flags nothing small.
  Skipped below 200 trusted rows or 20 batch rows. Both defaults are starting
  points; on the lab set, 3,000 row slices from the start, middle and end flagged
  0 to 3 columns.
- **Duplicate concentration (warning):** more than
  `FLOD_SCREEN_MAX_DUPLICATE_SHARE` (default 0.5) of a batch of 20 or more rows
  copies feature values already in the batch.

A rejected batch stays staged and the merge returns 409. The Auto Label page
then offers to merge it anyway, and a forced merge is recorded as forced in the
ledger. `scripts/validate_training_data_trust.sh <training.csv>` runs the
screens against a real set: a clean batch passes, a label swapped batch is
rejected, a repeated row draws the warning, and the ledger checksum matches.
Every merged batch is also kept exactly as received in
`<training csv>.batches/trusted/`, and every refused batch in
`<training csv>.batches/rejected/`, one read only file named by time and
checksum (a batch is archived once per tier). The ledger entry names the
archive file and the reviewer, which is the signed in account that pressed the
merge button. The client cannot set it. So a batch is a candidate while
staged, trusted once merged, and rejected when the screens refuse it.

### Labelling a time range from log analysis

The Auto Label page has a "Label a time range" panel for this: pick a start
time, an end time and a label, then stage the range. It calls
`POST /api/auto-label/stage-range` with `{"start", "end", "label"}` (Unix
timestamps, label 0, 1 or 2), which copies the captured rows in that range from the
pretraining, anomalous and DDoS capture files into the staged file under the
label you give. Use it after investigating a pattern in the logs. The rows
then follow the usual review and merge, and the ledger counts them as
operator labelled. It stages at most 5000 rows per call and skips rows that
are already staged.

## Capture Under the Tuning You Deploy

The classifier and the Isolation Forest are trained on feature rows, and two
of those columns, `sigma_h` and `sigma_r`, are the sensor's learned standard deviations, clamped between the
configured sigma floors and ceilings. A training set captured under one set of
floors and a sensor running another hold the same traffic at different
values in those two columns.

The Random Forest and the second model barely use them (importance 0.0015 and
0.0020 for `sigma_h` and `sigma_r` in the Random Forest). The Isolation Forest
fits on every column, so it is affected. Measured on 2026-09-18: the
canonical training set was captured with `sigma_h` near 0.05 to 0.08 and `sigma_r`
pinned at 50.0 in 57% of rows, and rows from a gateway running recalibrated
floors carry `sigma_h` 0.4944. An Isolation Forest trained on the training set
flagged 100% of those gateway rows as outliers. With only those two columns
swapped into the training set's range, it flagged 27.3% of the Normal rows and 0.0%
of the Flash Crowd rows.

Practical rules:

- Run `scripts/calibrate.py` first, apply the floors, and leave them alone
  for the whole capture. Calibrating again mid-session splits the file into
  regimes.
- Rows captured on a deployed gateway (`ddos_capture.csv`,
  `anomalous_capture.csv`, the auto-labeled file) are in the deployed
  regime. Do not pool them with an older training set without checking the two
  columns first: `sigma_h` and `sigma_r` per label, distinct values, and
  the share sitting exactly on a floor.
- A sensor restart re-runs warm-up for every target, and baselines restore
  from disk. Restarting during a capture mixes warm-up rows and restored
  baselines into one session.

## Confidence and Tree Depth

`auto_label.py` accepts a row only when both models pick the same class with
probability at or above `AUTO_LABEL_CONFIDENCE_THRESHOLD` (default 0.90). A
Random Forest's probability is the average of its trees' leaf purities, so
its ceiling depends on tree depth. The depth sweep used to pick the simplest
depth within `ACCURACY_TOLERANCE` of the best accuracy, which on the current
training set is depth 3, tied with depths 4 and 5 at 0.997. It now also measures,
for every depth, the share of held-out rows classified correctly at or above
`AUTO_LABEL_CONFIDENCE_THRESHOLD`. Among the depths within the accuracy
tolerance it keeps those within 2 points of the best share and takes the
simplest, which is depth 6 on the current training set (0.995 accuracy, 88% of
held-out rows correct at 0.90 or above, against 75% at depth 3).

On live DDoS windows from the gateway, the depth 3 forest tops out near 0.86
and calls every one of them DDoS. Refitting on the same data at depth 4 puts
93% of the same rows at or above 0.90, with the same 100% called DDoS and the
same leave one session out accuracy. At depth 3 the 0.90 gate sorts rows by
which coarse leaf they land in. In the 2026-09-18 runs it accepted 445 of
16,585 DDoS rows in one pass and 6,788 of 26,317 in another, and 71% of the
rejected rows sat between 0.85 and 0.90. Lowering the threshold to 0.85
would have accepted 20,642. On the 26,316 DDoS windows the 2026-09-19 benchmark
captured in its attack phases, 64% of those depth 3 calls reach 0.90, against 90%
at depth 5 and 96% at depth 6.

After the 2.2.0 retrain the sweep picked depth 10, and 95.0% of 49,881 captured DDoS
windows clear 0.90, with the gate accepting 94.9% of them. Of the windows the models
doubted it accepted 29.8% (see
[Lessons Learned](lessons-learned.md#a-confidence-gate-that-depended-on-tree-depth-and-a-labeler-that-scored-nothing)).
`scripts/measure_confidence_gate.py` reports these figures for the installed models.

At depth 3 neither depth turns the confidence gate into a quality filter. The check that
adds independent information is the second model, a different algorithm, and
the freshness rule below.

The freshness rule compares file modification times: a row is eligible only
if both models were saved after it was captured. Retraining on unchanged data
saves new files with functionally identical models, so passing the rule shows
only that the models were re-saved.

## Labeling From a Benchmark

**File:** `scripts/label_from_benchmark.py`

The live benchmark records which traffic classes ran in each phase and when the
phase began, so a captured window inside a phase has a known label without any
model's opinion. The script reads one or more benchmark run directories and the
capture files copied from the gateway, and writes a 13 column CSV in the training
format:

```bash
scripts/label_from_benchmark.py \
    --run benchmark-live-results/session_X/kernel_run1 \
    --run benchmark-live-results/session_X/pcap_run1 \
    --capture ddos_capture.csv --capture anomalous_capture.csv \
    --out benchmark_labeled.csv
```

A phase with attack traffic is DDoS, a phase with Flash Crowd and no attack is
Flash Crowd, and a phase with only Normal traffic is Normal. Rows in the first 15
seconds and last 15 seconds of a phase (`--margin`) and phases with no traffic
are skipped. By default only labels 0 and 1 are written, since the capture files
hold windows the models called DDoS or doubted, so a Normal or Flash Crowd row in
them is one the models got wrong. `--labels 0,1,2` adds the DDoS rows.

This is how a shape the training set lacks gets into it. The benchmark's `hot` Flash
Crowd variant (one source far above the rest) has a dominant source share of 0.2
to 0.3, where the training set's Flash Crowd rows have 0.03 to 0.09, and a depth 3
forest calls it DDoS. Merge the output into the training CSV the way any other
labeled rows are merged, then retrain. `train.py` drops Flash Crowd rows below
100 packets per second, so a hot window below that rate does not reach training.

## Where Merge Writes

The dashboard's Merge appends into `TRAINING_CSV_PATH`, and the periodic
retrain job trains on the same file. `install.sh` and `update.sh` set both
from one `--training-csv` flag, so a merge lands in the data the next retrain
reads. Point the flag at a file you are prepared to grow, and keep any reference
dataset elsewhere.

`update.sh` regenerates the `ddos-stage2` unit on every run and writes
`TRAINING_CSV_PATH` only when the flag is given. Running it without the flag
removes the setting, and the dashboard then reports "No training CSV is
configured" and disables Merge. That is the intended behavior for an
unset path, and it also happens by accident after a plain `update.sh`.

## The first days on a new network

A network with no earlier logs starts with models trained elsewhere and builds its own
data in place. The steps, in order:

1. **Install.** `scripts/install.sh` downloads and verifies the published portable models
   (see "Starting models for a fresh install" below). They were trained in the simulated lab
   environment, so treat their verdicts as a starting point.
2. **Warm up.** Stage 1 learns each target's own rate and entropy from its live traffic.
   No dataset is needed, and the first 200 windows of each target take no enforcement action
   from the models.
3. **Calibrate.** Run `scripts/calibrate.py --apply --auto-debug` once warm-up has finished
   on a period of ordinary traffic. It derives the sigma floors from the site's own spread
   and writes `tuning.env`.
4. **Review.** Windows the models doubt or call DDoS are appended to `anomalous_capture.csv`
   and `ddos_capture.csv`. The Auto Label page lists them for a person to label, and rows the
   two models agree on with confidence are labeled automatically.
5. **Seed the attack classes, with authorization.** A site that never sees an attack or a
   surge cannot label either. With the operator's written approval, `lab/campaign` holds the
   generators this project used (a Locust Normal profile, a Flash Crowd generator, and
   attack scripts) and `scripts/label_from_benchmark.py` labels the capture from the phase
   schedule. Run them from a host on the site's network, in a maintenance window, against
   hosts the site owns.
6. **Retrain.** The retrain timer fits all three models on the merged set. The first model
   built on the site's own data replaces the published one only if it passes the promotion
   gate.

What stays open is the data itself: the site's own DDoS and Flash Crowd rows exist only
after step 5 or a real event, and the published models carry the site until then.

## Portable features

The portable set is the default since 1.14.0, and every model is trained on it.
Raw rate and entropy values make a model learn the scale of the network it was
captured on, so `train.py`, `train_isolation_forest.py` and `train_second_model.py`
train on baseline-relative features. `FLOD_FEATURE_SET=local` selects the raw set
again. Each model's `.meta.json` records its `feature_set`, and Stage 2 refuses to load
a model whose recorded set differs from `FLOD_FEATURE_SET`. The portable features are:

| Feature | Definition |
|-|-|
| `rate_z` | `(ewma_rate - mean_r) / max(sigma_r, floor * mean_r)` |
| `rate_ratio` | `ewma_rate / mean_r` |
| `entropy_z` | `(entropy - mean_h) / sigma_h` |

The set also keeps `proto_ratio`, `dominant_ip_ratio`, `source_port_entropy`,
`ttl_variance` and `fingerprint_diversity`, which do not depend on traffic volume.
Raw entropy is left out because its range depends on the site's address pool.
The floor is `FLOD_RATE_Z_FLOOR_FRACTION`, 0.05 by default, a starting point that has not been proven. Stage 1's own `sigma_r` floor is an absolute packets per second
figure, so the relative floor keeps the feature comparable across sites. Rows with a
non-positive `mean_r`, `sigma_r` or `sigma_h` are dropped and counted, since the
features divide by them.

### The V16 columns

A capture made with the V16 sensor also carries the six protocol shares (`proto_tcp`,
`proto_udp`, `proto_icmp`, `proto_sctp`, `proto_gre`, `proto_esp`) and the six flow state
values (`syn_ratio`, `teardown_ratio`, `flow_count`, `flow_density`, `flow_persistence`,
`flow_long_lived_share`), all before `label`. The three trainers add all twelve to the
feature list when the CSV has every one of them, and refuse a CSV that has only some.
A CSV without them trains the earlier set, so older data still works. Stage 2 builds each
model's input from the columns that model was trained on, so a model from before V16 and a
V16 model can both run. Automatic labeling reads capture files that carry only the base
columns, so it stops scoring while a loaded model needs the V16 columns (it still trims).
`lab/run_protocol_campaign.sh` captures ICMP, UDP, SCTP, GRE and ESP examples with
`traffic-gen/scenarios/proto_traffic`.

A checkout run saves the portable models as `ddos_rf_model_portable.joblib`,
`ddos_if_model_portable.joblib` and `ddos_gb_model_portable.joblib` unless
`MODEL_PATH`, `IF_MODEL_PATH` and `SECOND_MODEL_PATH` say otherwise; an install
sets them to the plain names in `/var/lib/flod`, which Stage 2 loads. Train all
three on the same feature set, because the automatic labeling agreement check
compares two models and needs both on the same representation.

### Starting models for a fresh install

A new install has no baseline of its own, so it starts from the published portable
models. `scripts/publish_models.sh <dir> <models-tag>` attaches the three models, their
metadata and a signed `SHA256SUMS` file to a GitHub release tagged `models-<version>`, and
refuses a model that was not trained with the portable set. The signature is made with
the ed25519 key in `FLOD_SIGNING_KEY`, whose public half is pinned in
`scripts/models_allowed_signers`. `install.sh` runs `scripts/fetch_models.sh`, which
downloads the newest `models-*` release, verifies the signature and every file against
`SHA256SUMS` (`scripts/verify_models.sh`), checks the recorded feature set, and installs
the files into `/var/lib/flod` as root. A release without a valid signature is refused
unless `FLOD_ALLOW_UNSIGNED_MODELS=1` is set. It never replaces models that already exist
unless `--force` is given, and a failed download only prints a warning
(`FLOD_SKIP_MODEL_DOWNLOAD=1` skips it). The retrain timer then retrains on the installed
training set with the same portable set, so the starting models are replaced by ones
trained on the operator's own traffic. The published models were trained in the simulated
lab environment, so they are a starting point. A model file is a pickle and loading one
runs code, so the signature is what lets an installer trust it: anyone who can replace
release assets cannot produce a valid signature without the private key.

The data the models were trained on is published as well. Published training sets live in
`lab-datasets-*` GitHub releases. The current training set is the v14 set,
`training_data_merged_v14_20261230.csv.gz` (146,274 rows: 64,026 Normal, 44,027 Flash
Crowd, 38,221 DDoS), in the `lab-datasets-20261231` release, and the signed v14 models are
the `models-2.9.0` release. The v13 set (142,172 rows) is
`training_data_merged_v13_20261230.csv.gz` in the `lab-datasets-20261230` release, with
its raw captures and checksums. The v11 set (135,309 rows) is
`lab/training_data_merged_v11_20261228.csv` in the repository, and the other
lab datasets and benchmark reports are in the `lab-datasets-20261228` GitHub release (the
19 Dec packet captures stay in `lab-datasets-20261219`). Earlier versions, v6 to v10, stay
in `lab/` so the dated results that used them can be reproduced: the Isolation Forest
leave one session out script and the CIC replay default to v6, and the 25 Dec models were
trained on v9. `lab/README.md` lists each version and what was added to it. The model
release notes link to that data and the dataset release notes link back to the models.

`scripts/loso_scaled_validation.py` checks portability: leave one session out, with
scaling applied only to the held-out session. In the simulated lab environment the
raw feature set fell from 0.98 to 0.19 accuracy outside its own scale, and the
portable set from 0.95 to 0.87. Removing `dominant_ip_ratio` cost nothing on the lab
data but dropped accuracy to 0.52 under a synthetic shift in network layout, so all
five scale-free columns stay in the set. The Isolation Forest has no evaluation
against labels yet, and no second network or public dataset has been tested, so the
accuracy outside the simulated lab is not established.
