# Benchmark Results

Full output of `scripts/benchmark_fixed_threshold.py`, run against the
corrected, merged V7 training set (60,891 rows, 21 sessions across Normal,
Flash Crowd, and DDoS). See [Roadmap](roadmap.md#benchmark-flod-vs-fixed-threshold)
for the summary and the methodology decisions behind this script.

## Environment

Everything below ran on the gateway of the simulated lab environment that
this project deploys and verifies against, and on no laptop or shared CI
runner. The numbers are only meaningful relative to this specific machine.

| | |
|-|-|
| CPU | Intel(R) Core(TM) i7-8650U @ 1.90GHz, 4 vCPUs, 1 thread per core |
| Memory | 3.8 GiB total |
| Disk | 15 GB root filesystem, 4.4 GB free at the time of this run |
| OS | Fedora Linux 44 (Server Edition), kernel 6.19.10 |
| Virtualization | VMware guest |
| Python | 3.14, scikit-learn 1.9.0, joblib 1.5.3 (the exact pins in `stage2/requirements.txt`, run from the deployed venv at `/opt/flod/stage2/venv`, not an ad hoc one) |

A 4 vCPU, 3.8 GiB VM is a modest machine by design: FLOD's stated job is
running on the gateway alongside the traffic it inspects, not on
dedicated training hardware. The performance numbers below describe what
that machine can do, not a best case.

## Dataset

60,891 rows after merging the original 35,442 row capture with a fresh
25,449 row recapture using jittered traffic generators. 59,489 rows survive
the same cleaning `stage2/train.py` applies (duplicate rows, warm-up-rate
Flash Crowd rows, idle-rate DDoS rows). 21 independent sessions: 9 Normal,
7 Flash Crowd, 5 DDoS by session count (rows per session vary; see
`train.py`'s own session table for the per-session breakdown).

## RandomForest: Leave-One-Session-Out

Every prediction below comes from a model that never saw its own row's
session during training.

```
max_depth=1:    LOSO accuracy=0.980
max_depth=2:    LOSO accuracy=0.986
max_depth=3:    LOSO accuracy=0.997
max_depth=4:    LOSO accuracy=0.997
max_depth=5:    LOSO accuracy=0.997   <- selected
max_depth=6:    LOSO accuracy=0.995
max_depth=7:    LOSO accuracy=0.995
max_depth=8:    LOSO accuracy=0.995
max_depth=9:    LOSO accuracy=0.993
max_depth=10:   LOSO accuracy=0.993
max_depth=None: LOSO accuracy=0.992
```

Full 3-class report at the selected depth:

```
                 precision    recall  f1-score   support

     Normal (0)       0.99      1.00      1.00     20079
Flash Crowd (1)       1.00      1.00      1.00     22157
       DDoS (2)       1.00      0.99      0.99     17253

       accuracy                           1.00     59489

Confusion matrix:
[[20039     1    39]
 [    0 22148     9]
 [  122    19 17112]]
```

## Isolation Forest: Leave-One-Session-Out

`stage2/train_isolation_forest.py`'s own reported outlier rate is measured
on the same data it fit on, since the model is unsupervised and has no
held-out label to score against in production. This benchmark holds it to
the RandomForest's own standard instead: contamination is picked once
against the full dataset (matching the production script exactly), and
only the resulting single value is then evaluated under full LOSO.

```
contamination=0.01:  DDoS outlier rate=2.4%,  benign outlier rate=0.4%,  separation=+0.019
contamination=0.02:  DDoS outlier rate=5.3%,  benign outlier rate=0.7%,  separation=+0.046
contamination=0.05:  DDoS outlier rate=12.9%, benign outlier rate=1.8%,  separation=+0.112
contamination=0.075: DDoS outlier rate=19.8%, benign outlier rate=2.5%,  separation=+0.173
contamination=0.1:   DDoS outlier rate=26.9%, benign outlier rate=3.1%,  separation=+0.238  <- selected
contamination=0.15:  DDoS outlier rate=38.6%, benign outlier rate=5.3%,  separation=+0.333  (over the 5% benign cap)
contamination=0.2:   DDoS outlier rate=54.4%, benign outlier rate=5.9%,  separation=+0.485  (over the cap)
contamination=0.25:  DDoS outlier rate=70.9%, benign outlier rate=6.2%,  separation=+0.647  (over the cap)
```

Held-out outlier rate by scenario at `contamination=0.1`:

```
Normal       7.7% of 20079 rows flagged as outliers
Flash Crowd  0.0% of 22157 rows flagged as outliers
DDoS        51.1% of 17253 rows flagged as outliers
```

**A note on reproducibility worth stating plainly.** The Isolation Forest
model this project actually deploys, `ddos_if_model.joblib`, is trained by
`train_isolation_forest.py`, which selected `contamination=0.15` on this
same dataset, not the `0.1` this benchmark selected. Both scripts share
identical filtering and feature logic, but `train_isolation_forest.py`
does not sort rows by timestamp first and this benchmark's shared
`load_and_prepare()` does; `IsolationForest`'s random sampling draws from
array position, not row identity, so a different row order can select a
different contamination candidate even with the same `random_state`. Not
a bug in either script, a real sensitivity of the algorithm to input
order that happens to matter here because the separation-vs-cap
selection criterion sits close to a boundary between candidates. The
numbers above describe the Isolation Forest's general held-out behaviour
faithfully; they are not a byte-for-byte description of the specific
`ddos_if_model.joblib` this project ships. Worth unifying (add the same
timestamp sort to `train_isolation_forest.py`) as a small follow-up, not
done as part of this benchmark.

## Isolation Forest, portable feature set: Leave-One-Session-Out

Roadmap stage E: the same held-out standard as above, run with
`scripts/loso_isolation_forest_portable.py` against the merged
120,976-row training set under `FLOD_FEATURE_SET=portable`, after
cleaning, 109,899 rows across 771 LOSO-eligible sessions.

```
contamination=0.01:  DDoS outlier rate=3.4%,  benign outlier rate=0.2%,  separation=+0.033
contamination=0.02:  DDoS outlier rate=6.9%,  benign outlier rate=0.3%,  separation=+0.066
contamination=0.05:  DDoS outlier rate=14.6%, benign outlier rate=1.8%,  separation=+0.128
contamination=0.075: DDoS outlier rate=22.0%, benign outlier rate=2.6%,  separation=+0.194
contamination=0.1:   DDoS outlier rate=26.6%, benign outlier rate=4.4%,  separation=+0.222  <- selected
contamination=0.15:  DDoS outlier rate=32.8%, benign outlier rate=9.1%,  separation=+0.237  (over the 5% benign cap)
contamination=0.2:   DDoS outlier rate=42.4%, benign outlier rate=12.5%, separation=+0.299  (over the cap)
contamination=0.25:  DDoS outlier rate=48.3%, benign outlier rate=17.2%, separation=+0.311  (over the cap)
```

These numbers already include a fix (`FLOD_RATE_FLOOR_PPS`, default
1.0 pps, in `stage2/portable_features.py`) for a confirmed bug:
`rate_ratio` had no floor on its denominator, and `rate_z`'s own floor
shrank to nothing exactly when `mean_r` itself was near zero, which
18.5% of rows in this dataset are, across all three labels. That
produced `rate_ratio` values up to 11 million on otherwise ordinary
rows regardless of label, and an Isolation Forest isolates extreme
values fastest by design, so it was spending its budget on those
artifacts instead of actual DDoS rows. Before the fix this same LOSO
run took 1641.4s; after it, 819.0s, on the identical dataset.

Held-out outlier rate by scenario at `contamination=0.1`:

```
Normal        7.4% of 49700 rows flagged as outliers
Flash Crowd   0.7% of 32656 rows flagged as outliers
DDoS         30.0% of 27543 rows flagged as outliers
```

Reading an outlier flag as a DDoS vote: precision 67.9%, recall 30.0%,
F1 41.7%, false positive rate 4.7%, false negative rate 70.0%. Flash
Crowd correctly left alone 99.3%. The fix raised precision (65.6% to
67.9%), lowered the false positive rate (5.2% to 4.7%), and raised
Flash Crowd retention (98.3% to 99.3%), but recall barely moved (29.5%
to 30.0%) and stays far below the local feature set's 51.1% above.
See [known-gaps.md](known-gaps.md) for what that remaining gap does
and does not establish.

## Detection comparison

RandomForest and Isolation Forest as evaluated above, against a fixed
threshold at 3x the observed Normal mean rate (62.95 pps), chosen once
before scoring, per [Roadmap](roadmap.md#benchmark-flod-vs-fixed-threshold)'s
stated methodology.

```
Scenario          Rows   RandomForest   Isolation Forest      Fixed
Normal           20079           0.2%               7.7%       0.0%
Flash Crowd      22157           0.0%               0.0%     100.0%
DDoS             17253          99.2%              51.1%      98.9%
```

For Normal and Flash Crowd, the figure is a false-positive rate (lower is
better). For DDoS, it is recall or outlier rate (higher is better).

```
RandomForest (trained classifier, held-out)
  precision=99.7%  recall=99.2%  f1=99.5%  fpr=0.1%  fnr=0.8%

Isolation Forest (held-out, outlier-as-DDoS-vote, a narrower question than
what it is actually for; see the reproducibility note above)
  precision=85.1%  recall=51.1%  f1=63.8%  fpr=3.6%  fnr=48.9%

Fixed threshold
  precision=43.5%  recall=98.9%  f1=60.4%  fpr=52.5%  fnr=1.1%
```

Flash Crowd traffic correctly left alone, the operational number this
benchmark exists to surface, since a fixed threshold cannot structurally
tell a legitimate surge from an attack the way the trained models can:

```
RandomForest:      100.0%
Isolation Forest:  100.0%
Fixed threshold:     0.0%
```

## Performance

Training and prediction cost of a production-shaped fit on the full
dataset, not the LOSO sweeps above (those exist to pick a hyperparameter
and measure generalisation, and say nothing about runtime cost). Packets/sec, Gbps, and
Stage 1 overhead need a live traffic phase and are out of reach of a CSV
replay by construction; they belong to a later benchmark phase once the
XDP rate limiter comparison arm exists.

```
RandomForest:
  fit:      1.70s on 66,471 rows (balanced training set)
  predict:  0.100s on 59,489 rows (596,564 rows/sec, 0.002 ms/row)
  model size on disk: 420.9 KB

Isolation Forest:
  fit:      0.61s on 59,489 rows
  predict:  0.209s on 59,489 rows (284,372 rows/sec, 0.004 ms/row)
  model size on disk: 1022.1 KB
```

Both models predict fast enough, on this modest 4 vCPU VM, to classify
every window Stage 1 could plausibly produce with room to spare; window
cadence is measured in seconds, prediction here is measured in
milliseconds per tens of thousands of rows.

Evaluation-only costs, and not representative of a deployed gateway's cost (a single
production fit, above, is): the RandomForest's 11-depth LOSO sweep took
403.8s; the Isolation Forest's single-contamination LOSO evaluation took
12.0s.

## System resource usage

Measured from this process's own CPU accounting (the standard library
`resource` module), not an external sampler polling over SSH, since an
earlier attempt at SSH-based sampling for this same exercise proved
unreliable and is not repeated here.

```
Phase                              Wall       CPU   Cores~   Peak RSS
load and prepare                   0.2s      2.7s      n/a    184 MB
RandomForest LOSO sweep          403.8s   1406.9s      3.5    283 MB
Isolation Forest contamination     5.9s      6.0s      1.0    283 MB
Isolation Forest LOSO             12.0s     12.2s      1.0    283 MB
production-shaped fit and predict  2.8s      7.4s      2.7    283 MB
total                            424.6s   1435.3s      3.4    283 MB
```

Peak RSS is a whole-process high-water mark, not an isolated reading per
phase: each row is the peak up to and including that phase. 283 MB peak
against 3.8 GiB available is comfortable headroom on this VM; disk usage
changed by under 25 KB over the entire run, this workload's footprint is
the two model files, nothing more.

The RandomForest LOSO sweep is the only phase that meaningfully uses more
than one core (3.5 of 4 on average), because `n_estimators=100,
n_jobs=-1` parallelises tree construction within a single fit; the
Isolation Forest phases run closer to one core, since each of their fits
is individually smaller and the loop between sessions is sequential.

## Reproducing this

```bash
python3 scripts/benchmark_fixed_threshold.py <path-to-training-csv>
```

Needs at least two independent sessions per label for LOSO to run at all.
Wall time scales with session count and dataset size; on this VM, the
21-session, 60,891-row run above took just over seven minutes end to end.

## CIC-DDoS2019 zero-shot portability

Roadmap stage G. Everything above in this document ran on the sensor
VM, against this project's own lab-captured traffic. This section is
different on both counts: it ran in this project's own sandboxed
replay environment (a veth pair, not the sensor VM), and it scores the
portable-feature-set models against CIC-DDoS2019, a public dataset
captured on a different, unrelated network, that the models never saw
during training. Full procedure, scripts, and the reasoning behind each
step are in [`lab/cic_replay/README.md`](../lab/cic_replay/README.md).

Two slices of the CIC-DDoS2019 `03-11` capture (a Portmap-burst and a
Syn flood, both independently confirmed by raw packet counts to be
actual concentrated floods against the dataset's own victim IP) were
sliced into fixed-size sub-bursts and replayed through Stage 1's real
pcap capture backend at a paced rate, one sub-burst at a time with a
pause between each (native-speed and single-piece capped replay both
degraded the delivered traffic; see the README for why). All three
portable models (RandomForest, GradientBoosting, Isolation Forest,
retrained on `training_data_merged_v6_20261211.csv` after the
`mean_r` floor fix above) were then scored against the resulting
capture, ground truth asserted directly as DDoS for the rows confirmed
by measured rate to actually carry the flood:

| Chunk | Rows scored | RandomForest | GradientBoosting | Isolation Forest |
|-|-|-|-|-|
| Portmap-burst | 354 | 100.0% | 100.0% | n/a |
| Syn flood | 3,278 | 100.0% | 100.0% | n/a |
| Combined | 3,632 | 100.0% | 100.0% | 30.5% |

RandomForest and GradientBoosting, having never seen this dataset or
this network, correctly flagged every scored row as not-Normal. The
Isolation Forest caught less than a third, consistent with its own
held-out recall under the portable feature set above (30.0%); it is
not scored per chunk since its outlier flag carries no class, just an
outlier/not-outlier call on the combined set.

A separate replay of CIC-DDoS2019's own benign traffic (see
`lab/cic_replay/README.md`'s benign-extraction procedure: real
BENIGN-labelled flows on ports where the dataset's own attack traffic
on that port was negligible, extracted from the raw pcaps and replayed
at native timing since the rate itself is what is being measured)
gives the other half of the same test, false positives on real
external legitimate traffic rather than the lab's own held-out figure:

| Model | Rows scored | False positive rate |
|-|-|-|
| RandomForest | 6,182 | 0.6% |
| GradientBoosting | 6,182 | 1.4% |
| Isolation Forest | 6,182 | 0.5% |

**These are attack recall and false positive figures, not accuracy.**
See [known-gaps.md](known-gaps.md) for what this result does and does
not establish.

**Which rows were scored, and why, decided before any model ran.**
Both exclusions below are thresholds on the sensor's own measured
`ewma_rate`, fixed before scoring and never adjusted against any
model's predictions:

- Portmap-burst: of 502 rows captured inside the replay's start/end
  timestamps, 148 (29.5%) were excluded for reading below 500 pps, the
  pre-burst ramp before the flood actually started (the kept rows sit
  at 1,150-2,007 pps). 354 rows scored.
- Syn flood: of 3,801 rows captured, 523 (13.8%) were excluded the
  same way (the kept rows sit at 501-1,591 pps). 3,278 rows scored.
  The sub-burst replay with a pause between each sub-burst did not
  stall the way a single continuous replay of the same traffic did in
  an earlier attempt at this benchmark; every sub-burst completed
  within its own window and the whole replay ran in under 20 minutes.

No rows were excluded from the benign capture: CIC-DDoS2019's own
benign traffic has no comparable ramp to exclude.

**What this does not test.** See [known-gaps.md](known-gaps.md) for the
Flash Crowd coverage gap this benchmark leaves open.

## Mendeley Flash Crowd dataset assessment

The Mendeley Data set "Data for Grouping Detection and Forecasting
Security Controls Using Unrestricted Cooperative Bargains" (authors at the
University of Sao Paulo, research use only) was assessed as a source of
external Flash Crowd data. It cannot be replayed through the models. No
model was scored against it.

**Contents.** 78 samples (A001 to A078, 7z compressed CSV, 228 MB
archive) of 500,000 rows each, from one e-commerce site. The samples
span Nov 21 2014 (before Black Friday), Nov 28 (during) and Dec 5
(after). Each row is one HTTP request: masked source address, method,
URI class, status, bytes, response time, user agent, cookie, and the
verdicts of a web application firewall and a second firewall.

**Why it cannot be replayed.** The models consume packet level features:
source port entropy, TTL variance, TCP option fingerprint diversity and
protocol mix. The request logs carry none of them, and the traffic
cannot be reconstructed into packets. The only label is the capture day
and the second firewall's rule code (1,615 of the 500,000 rows in A001),
so there is no Flash Crowd tag per row.

**What carries over.** Request rate per second, source entropy and
dominance can be computed from one second windows. Sample A001 (Nov 21,
an ordinary day) gives:

| Feature | p5 | p50 | p95 |
|-|-|-|-|
| Requests per second | 485 | 621 | 793 |
| Source entropy (bits) | 4.16 | 5.08 | 5.83 |
| Source dominance | 0.25 | 0.38 | 0.51 |

The remaining samples were not profiled. A check that the Nov 28 surge
raises rate while entropy and dominance stay in their ordinary range
would be consistent with how the system treats a Flash Crowd, but it
would exercise the thresholds and not the trained classifiers.
