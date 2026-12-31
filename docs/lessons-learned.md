# Lessons Learned

A record of real bugs found during development, kept because most of them
generalize past this specific project. Grouped by shape. Every
entry here ends in a fix or a rule adopted afterward. What is still open is
in [Known Gaps](known-gaps.md).

## A fix that compiled, passed its own tests, and did nothing

Sustained legitimate traffic growth could freeze a target's rate baseline
permanently: once the rate climbed past a boundary learned from an earlier,
lower-rate baseline, every subsequent window flagged too, which kept
cooldown re-armed, which kept the baseline from ever updating to catch up.
The fix added a cap, `--max-baseline-freeze-windows`: past that many
consecutive frozen windows, the current traffic is accepted as the new
baseline regardless.

It compiled, passed 74 tests, and changed nothing in practice. The escape's
own log line fired exactly as designed, but a separate, pre-existing
outlier check independently gated the same update and rejected the sample
the escape had just forced through, because a sample that spent hundreds of
windows building pressure against a frozen boundary necessarily deviates
from that boundary's stale mean and standard deviation by a wide margin,
which is precisely what an outlier check is built to catch. The escape and
the outlier check were both individually correct and mutually canceling.
Fixed by having a window that is clean specifically because it escaped a
freeze also bypass the outlier check for that one window, since the whole
point of forcing the escape is to trust the sample.

The lesson isn't "test more." Both pieces had tests, and both passed. It's
that two correct, independently-reasoned safety mechanisms can defeat each
other silently, and the only way to catch that is watching the actual
number the fix is supposed to move, not just the log line announcing that
it tried to.

## Data that looked fine at the row-count level and wasn't

**A curl-loop traffic generator that never sent a single request.** Deployed
with a `#!/bin/sh` shebang but written in bash (array syntax, `mapfile`,
`[[`). On a host where `/bin/sh` is a symlink to busybox rather than bash,
that shebang runs the script under an interpreter that doesn't implement
`mapfile`, which fails on the very first line that needs it. Under `set -e`,
that's the whole script: it exits before starting a single worker, silently,
for the entire configured duration. A full capture campaign completed
cleanly, three cycles, thousands of rows, no errors anywhere in the
orchestration log, and every row from that traffic class was a literal
zero-traffic window: rate, entropy, and every derived feature read exactly
zero. The row count and the cycle-completion log were both telling the
truth and both irrelevant; the bug was invisible at that level and only
showed up when the feature distributions themselves were checked before
trusting the data.

**A classifier trained on a stale tuning constant.** A rate floor was
recalibrated on the deployed sensor from its code default to a measured
value roughly seven times smaller. The training data backing the deployed
model predated that recalibration, so its own version of that feature was
pinned at the old, much larger floor for nearly every row, `max(raw,
old_floor)` swallowing whatever the real value would have been. Once the
sensor was recalibrated, live traffic's version of that same feature landed
in a range the model had never seen a single training example of, and the
model read the mismatch as "unlike anything in training," which is not the
same thing as "anomalous," on traffic that was otherwise unremarkable. The
model wasn't wrong about what it had learned; what it had learned no longer
matched what it was being asked to judge.

**Short sessions mislabeled by an automated capture script's own timing.**
An orchestration script starts an attack generator, sleeps through a ramp
period so the traffic has time to reach a representative rate, and only
then writes the new label. During that sleep, attack traffic is
already flowing into a window still stamped with the previous phase's
label. Six such sessions turned up in one capture: short, an elevated rate
that didn't match the label on them, sitting exactly at a phase boundary.
An early read using entropy alone flagged them as ambiguous, since some
looked lower-entropy (a concentrated flood's own well-known signature) and
some looked higher-entropy (closer to a legitimate crowd's signature, or so
it seemed). Checked against the real, correctly-labelled session
immediately adjacent to each one in the same capture run rather than
against entropy in isolation, all six matched their neighbor's real
signature, including the higher-entropy ones, because a distributed flood
legitimately reads high entropy too. The project's own detection design
already documents that as the reason randomized source spoofing evades an
entropy-only signal; the same fact almost caused a training row to be
mislabeled by the same mistaken assumption a defender could make. The
fix was the project's own already-documented rule for exactly this
situation, applied retroactively: relabel each contaminated session to
match what its own traffic actually measured, verified session by session
against a real neighbor, not discarded and not guessed at from one feature
in isolation.

## The same mistake, three times

A constant that's wrong for one deployment can only be fixed by
recompiling. This project hit that exact shape of bug three separate
times, on three unrelated pieces of tuning: an entropy floor sized from a
narrow sample of traffic, a set of baseline-drift and cooldown constants
added together in one pass, and BPF map capacities that were compiled in
rather than set by user space at load time. Each time, the fix was the
same: move the value onto a configuration struct with a command-line flag
and a documented default, explicitly described as a starting point rather
than a value proven optimal. None of the three fixes changed default
behavior; all three changed what an operator could do when the default
turned out to be wrong for their traffic, without needing a rebuild.

Three occurrences of the identical mistake is a pattern worth naming on its
own: "should this be configurable" is a question worth asking by default
for any threshold, before it has caused a visible problem.

## Trusting a metric without checking what it measures

An offline benchmark reconstructed one system's decision as `rate > mean +
k * standard_deviations`, using only the columns a training CSV already
carried, to compare against a fixed threshold. Run against the captured data, it
rated the adaptive system worse than the fixed threshold at correctly
leaving a legitimate traffic surge alone, backwards from the system's
actual deployed behavior. The reconstruction wasn't wrong about what it
computed; it modeled only the first stage's raw per-window rate gate, which
is *supposed* to fire on a legitimate surge, since that is an
unusual rate. It wasn't modeling the second stage, the trained classifier
that actually distinguishes a surge from an attack using entropy,
dominance, and protocol mix alongside rate, which is the part the real
system leans on for exactly the distinction the benchmark existed to test.
The proxy was internally consistent and still measured the wrong thing.

Re-run using the real, trained classifier under held-out
evaluation instead of a hand-derived stand-in, the same comparison flipped
entirely: 100% precision, 0% false-positive rate, and every real instance
of the legitimate surge correctly left alone, against the fixed threshold
flagging all of it. A benchmark script that runs cleanly and returns a
number is not the same claim as a benchmark that measures the thing it's
named after.

## Placeholder values that looked like real ones

Two separate sentinels, in two separate parts of the codebase, ended up
indistinguishable from real data once they left the code that produced
them. A fallback address used when nothing else could be resolved was a
real, in-range private IP, which could collide with an actual host on an
operator's network; a "no dominant source" placeholder for an empty
measurement window was `0.0.0.0`, syntactically a valid address, which
in one exported log turned out to be the single most common "source" in
the file, ahead of every real one, at nearly a fifth of all records.
Both were fixed the same way: the sentinel that reaches a human or a log
is now a value that cannot be confused with a real one, `"Unknown"`, not
an address indistinguishable from ordinary data until someone reads the
export closely enough to notice a suspicious concentration.

## Deployment convenience becoming a privilege boundary

Running the classification and enforcement service directly out of the
checked-out working copy, as root, is the shortest path from clone to
running system, and it was also a real privilege problem: the account
that ran `git clone` could still write to the code, the configuration, the
trained models, and the database that root then executed and trusted, all
in the same writable directory. The fix moved everything mutable, code,
virtual environment, models, configuration, and state, into two separate
root-owned locations outside the checkout, with the checkout's own
convenience commands (a plain development run, not an installed host)
deliberately left untouched, since a developer running their own code
under their own account crosses no privilege boundary the deployed service
does.

A related regression came from a well-intentioned fix elsewhere:
a change meant to stop the classifier from treating a sensor's warm-up
telemetry as steady-state traffic accidentally gated a set of
deterministic, always-on safety enforcement rules on that same warm-up
check, leaving a freshly restarted or newly added target completely
unenforced, no blocking, no rate-limiting, no alerting, for its first
couple hundred windows. Caught by a structured security review before it
shipped. The fix extracted the safety logic into its own
function that takes no warm-up parameter at all, specifically so a future
change to warm-up handling has no path back into gating enforcement by
accident the way one `if` wrapping too much code did the first time.

## A test that covered one input format

The live benchmark's analysis read the two capture backends' periodic status
lines the same way. One backend logs running totals and the other resets its
counters after every line, so each line is that interval's own count. The
test built lines in one format only. The first run on the other backend
printed negative packet counts, which cannot happen and should have been
read as a sign the parsing was wrong. The fix sums the
per-interval samples and differences the cumulative ones, and it was checked
against an independent sum of the raw log. The rule: build test input for
every format a parser accepts, and treat an impossible value as a bug in the
reader until shown otherwise.

## A low verdict rate that two models and two tests disagreed about

The 27 Dec benchmark gave a verdict on 33.6% (kernel) and 7.0% (libpcap) of the
flagged windows of a forged source flood that used one TTL and one TCP window.
The first reading was that the models lacked such a flood in their training set,
so 12 more sessions of it (6 with one TTL, 6 from a second attack tool) were
captured and the models retrained on 133,147 rows. A clean test of the same
flood on a fresh baseline then scored 99% on the old models as well as the new
ones, so the retrain alone did not explain the gap. The benchmark's own phase
sequence, with per host calibration first, gave 99.1% and 73.3% with the new
models. The old models were not run through that sequence, so what moved the
figure (the retrain, the calibration, the run) is not separated, and each
figure is one run per backend. The capture also had a labelling defect: the flood
runs 150 seconds but only the middle 100 carry label 2, so about 1,040 flood
windows per capture were labelled Normal and had to be relabelled by rate. The
rule: a rate from one run is a measurement of that run, so when a fix and a
changed condition arrive together, say which one was shown to matter.

On 28 Dec a second capture of six more `mixed` sessions was cleaned with the same
rule (written down in [training.md](training.md#the-clean-rule)), merged into a
135,309 row set and used to retrain. The clean validation of the same flood then
gave a verdict on 99.2% of 738 flagged windows (kernel) and 99.9% of 1,196
(libpcap), one run per backend. That does not show the extra capture moved the
rate, because the same test already scored 99% on the old models. The
labelling defect also repeated: 747 of 1,365 label 0 rows carried flood traffic,
and one session never received label 2 at all.

## A crowd verdict that depended on the generator's choice of TTL

The 29 Dec benchmark drew 425, 584 and 458 DDoS verdicts in about 1,550 windows per repeat
of the TTL crowd on the kernel backend, and 116, 1 and 1 on libpcap. The first candidates
were the floors that calibration derived for the kernel run and the 2.8.2 baseline change.
A trace on the gateway ruled both out. The crowd generator chose its TTL mode at random
(natural with probability 0.25, otherwise randomized). With natural TTLs the deployed
RandomForest called 1 of 4,740 windows DDoS, and with randomized TTLs about 11% of the
crowd windows. The two backends had simply drawn different modes.

The training set explained the 11%. Windows with a TTL variance above 1,000 and a rate 2 to
4.5 times the baseline were 243 DDoS rows against 11 Flash Crowd rows, because the TTL
diverse Flash Crowd captures had been taken at a low rate (median 0.53 times the baseline).
The model had learned that a spread of TTLs at a raised rate means an attack.

The fix was data. A campaign of TTL diverse Normal sessions that gain a TTL diverse Flash
Crowd (`lab/run_ttl_mixed_campaign.sh`) added 3,829 rows, the models were retrained, and
`scripts/validate_ttl_crowd.sh` passed on both backends, two repeats each, with no DDoS verdict
on the crowd windows and at most 0.8% on the Normal windows (limit 2%). The benchmark now pins
the randomized mode, so a repeat no longer depends on the draw. The rules: when two runs of
one scenario disagree, trace the input before blaming the instrument, and a generator that
randomises a property the model uses needs that property recorded with the run. A campaign
whose first two sessions ran while stale rate limits throttled the sources was dropped and
repeated, since the rate is the property being measured.

## Comparing runs after changing the instrument

Three benchmark reruns in one day each recalibrated the sensor's sigma floors
during their own first phase, restarted the sensor several times, and had the
network manager restarted on the gateway every two minutes. The escalation
figures moved from about 2% to about 36 to 73%, and the changes to the
instrument were enough to produce that on their own. The runs also wrote to
one results directory, so each overwrote the last one's phase markers before
they could be checked. The rules: fix the instrument before a session and
leave it alone until it ends, write each run to its own directory, and check
every reported figure against the raw files before it goes into a document.
Two figures in one hand-off report were wrong (a CPU maximum and a row count
that included the header) and were caught only by doing that.

## Data captured under a different configuration than the one deployed

A training set captured under one set of sigma floors was used to train an
Isolation Forest that then ran on a sensor with other floors. Two of its
inputs, the learned standard deviations, sat in a range it had never seen,
and it flagged every live window as an outlier. A benchmark write-up first
explained that as the lab's traffic differing from a captured session, which
was plausible and untested. Swapping just those two columns into the training set's
range changed the flag rate from 100% to 27% and 0%, which was the test that
should have come first. The rule: when a model misbehaves on live data, change
one input at a time before writing an explanation, and capture training data
under the tuning that will be deployed.

## A count written from arithmetic

A release note gave the Python test count as 312, worked out by adding the
tests written that day to the total the run had already reported. The run
had counted them already: the suite went from 303 to 308. The release notes
and two artifacts were corrected afterward, and the commit message that
carried the wrong number stayed, because rewriting pushed history costs more
than the error does. The rule: quote a test count from the run's own output,
and quote it after the last change to the tests.

## Two capture threads wrote one status line format

The live benchmark's analysis read the libpcap backend's `Capture: status` lines
as one running total. With an egress interface configured the sensor runs a
capture thread per interface, each logging its own cumulative counters under
the same message, so the lines interleave and the "total" jumped between two
unrelated series. The per phase packet counts looked plausible in the phases
with steady traffic and were wrong in the others. It surfaced in the first
backend comparison, where libpcap appeared to capture 14% of the interface's
traffic in the first phases and 100% later. Checking the raw log showed the
interface name in every line and the phases lining up with the wrong series.
A second trap sat next to it: libpcap logs the status only when a packet
arrives, so a quiet phase leaves a hole, and a total taken across the hole
credited the previous phase's traffic to the next one. Read every field a log
line carries before treating its lines as one series, and treat a boundary
sample that is much older than the log's normal cadence as missing.

## A silent generator that looked like a result

The `mp_flood` attack in the same session sent no traffic in either backend, and
the report still listed it with verdict counts of zero. The lab script has a
`#!/bin/sh` line and uses `mapfile`, which the machine's busybox shell lacks, so
it exits at once. This is the same fault the Flash Crowd generator had weeks
earlier. A phase whose interface counter reads near zero is a generator that did
not run, and reads differently from an attack the system failed to detect.

## A restart that fixes it is a symptom

For several sessions the gateway needed NetworkManager restarted every couple of
minutes before the dashboard showed traffic reaching the targets, and the working
theory was that the kernel backend's capture stalled. The interface counters told
a different story. The egress interface's own transmit counter was zero for
whole phases while incoming traffic never stopped, then jumped to normal during
NetworkManager's three 45 second activation attempts and fell to zero again
during the five minute backoff that followed. A profile set to DHCP on a
network with no DHCP server was failing every activation and taking the
interface's address and route down with it, and a restart only reset the retry
cycle. The capture backend was innocent, and the two runs differed only in when
someone restarted NetworkManager. A fix that has to be repeated is a symptom, so
find what the restart resets, and read the raw counters on both sides of the
component under suspicion before blaming it. Fixed by changing the profile to
`ipv4.method manual` with IPv6 off, which removed the retry cycle entirely: the
next session had no NetworkManager event on that interface.

## A pass that did not check its own inputs

Two benchmark sessions in a row reported a pass and were unusable. In the first,
a generator left running by an interrupted attempt sent 4,600 to 6,800 packets a
second through warm-up and calibration, so the sensor learned it as Normal and set a
rate floor of 209.3 against 2.5 for the same traffic on the other backend. The report
had warned that every target's sample was not peacetime traffic, and the summary said
pass. In the second, two copies of the script ran at once against one gateway and
fed traffic into each other's phases. Each failure showed in the raw interface
counters, and neither showed in the detection figures, which looked like a system
misbehaving. A run should prove its own preconditions (an idle interface, one driver,
a baseline learned from scratch) before it measures, and whoever reads the result
should read the calibration section first.

## The answer was where rows enter the queue

The auto-label job staged 21,867 rows and every one was DDoS, after runs that
included Normal and Flash Crowd phases. The two capture files that feed it only
receive windows the Random Forest called DDoS or the Isolation Forest flagged, so
ordinary traffic never reaches it in bulk, and 36,000 of the anomalous file's 50,000
rows were zero-traffic windows the job never labels. Reading where rows enter a
pipeline explained the result faster than reading the models. The Flash Crowd the
models misread had the same shape: a class that only shows up when it is
misclassified cannot be learned from the captures of the model that misclassifies it,
so its labels had to come from what the benchmark was sending.

## Waiting on a lock in the loop that must not wait

Stage 2 fell behind by tens of seconds while a background job scored a capture
file. The job held the file's lock through a whole read, score and rewrite pass,
one row at a time, and the receive loop blocked on that lock. The fix has two
halves: the job locks only to read and to swap in the result, and scores in one batch
per model (2 seconds against about 18 minutes), and the loop tries the lock without
waiting and queues rows in a bounded buffer. A loop that serves a live stream should
never block on something a slower job can hold.

## A log field stamped from the wrong window

`log_incident` read the most recent window across all protected hosts rather
than the one for the host actually being logged, so an action taken against
one host could be stamped with a different host's entropy measurement, and a
window with no measurement recorded as zero rather than null, indistinguishable
from a real zero reading. Fixed to record the value for the host itself, and
null when there isn't one. Existing rows were not rewritten, since the correct
value for them isn't recoverable: zero entropy on a row from before this fix
means unknown.

## A model that had never seen a legitimate crowd

Normal traffic shaped as one source far above the rest (a `hot` distribution)
drew DDoS verdicts on both capture backends and rate limits on more than 100
legitimate addresses. The RandomForest made the call correctly by its own
training: nothing in the training data was a concentrated but legitimate
crowd, so the shape read as an attack because none of its examples said
otherwise. `scripts/label_from_benchmark.py` labels captured windows straight
from the benchmark's own phase ground truth rather than a human guess, and
adding 176 such rows cut the `hot` variant from 65 verdicts and 620 rate
limits to 2 and 29 in the next clean run, confirmed again on a second
backend.

## Enforcement acted on a stale flow snapshot

During an attack-only phase, both capture backends rate limited the previous
phase's Flash Crowd sources along with that phase's own attack sources.
Enforcement read every flow in the sensor's 10 second snapshot, whatever host
it targeted and however old it was. It now keeps only flows to the window's
own host and ignores a snapshot older than 30 seconds.

## A generator paced too evenly to teach anything

`sigma_r`, the standard deviation Stage 1 learns for a target's rate, comes
from window to window variation in a smoothed rate. A load generator that
paces every request or packet on a fixed interval, rather than the
independent, uncoordinated timing real clients or a real botnet have,
produces almost no such variation, so `sigma_r` sat at its configured floor
for an entire capture no matter how much traffic was flowing, teaching a
model "this traffic is mechanically regular" instead of the class it was
meant to represent. Fixed on the generator side: randomised inter-request
wait time, an active source count that varies across a session, and short
randomised bursts in place of one continuous flood. Confirmed on a real
recapture: `sigma_r` varied across every label.

## A capture path that only fed two of three classes

`ipc_receiver.py` only ever consulted the Isolation Forest, and therefore
only ever wrote to the review queue, when the RandomForest had already
called a window Normal or Flash Crowd; a window it called DDoS never reached
that check, so DDoS could never grow through automatic labeling. It
compounded at training time too: `balance_classes()` upsamples every class
to match whichever is currently largest, so as Normal and Flash Crowd kept
growing from real auto-labeling runs, DDoS's fixed pool would have been
duplicated further each retrain just to keep pace, balanced in row count,
increasingly stale in diversity. Fixed with a third capture path,
`ddos_capture.csv`, that writes a window whenever the RandomForest
confidently calls it DDoS, re-scored by the same dual-model agreement,
confidence threshold, and freshness check as the other two, so DDoS gets the
same automated, gated path into training the other two classes already had.

## Comparing runs that weren't running the same thing

Three benchmark reruns recalibrated the sensor's floors during their own
first phase, restarted the sensor several times, and had NetworkManager
restarted every two minutes on the gateway underneath them. Escalation moved
from 0% to 2% to 36 to 73% across the reruns, and those changes to the thing
being measured are enough to explain all of it on their own, without needing
to doubt the detection logic itself. A benchmark run has to hold the sensor
still: set the floors, restart once, warm up, then run, and don't touch it
again until the run ends.

## A pure flood saturated ingress and still never touched the victim's own content

An in-kernel `pktgen` UDP flood, delivering up to roughly 100 Mbit/s and
90,000 pps to the victim with the gateway fully unprotected, produced no
measurable load or availability impact on the victim fixture (a single
nginx worker on a 1-vCPU VM) in the simulated lab environment. Shrinking
the victim's own resources to something this lab's attack volume could
actually threaten (a 30%-of-one-core `virsh schedinfo` CPU cap, plus a
permanent, SSH-exempted 1mbit bandwidth cap on its own NIC,
`traffic-gen/victim/victim_tc_cap.start`) still did not fix it: the
flood saturated the victim's ingress bucket (confirmed, ~98.5% of attack
packets dropped at the cap), but a UDP flood is ingress-only traffic,
and the cap's egress budget, an independent `tc htb` not shared with the
ingress policer, was never touched by it. The victim's actual content
(a file download, the thing a client cares about) travels over that
untouched egress budget, so no amount of ingress saturation ever slowed
it down, even while the shaper's own counters showed heavy drops.

The fix was not to shrink the cap further (an unrealistically tiny cap
would have made the whole demonstration less credible, not more) and not
to rebuild the cap as a single shared ingress+egress budget either,
though that remains a valid alternative. It was to change what the
attack does: `traffic-gen/scenarios/concentrated_flood`, a SYN flood
against the real listening port with fixed, unspoofed sources, forces
the victim to generate a SYN-ACK for every packet it receives, which is
real egress traffic on the same capped NIC. Confirmed by hand first (a
2MB download's throughput fell from ~120KB/s to ~39KB/s during the
attack, full recovery once it stopped, cap unchanged at 1mbit), then
inside the actual benchmark harness: the unprotected victim's
availability fell from 100% to 0.0% in every attack phase, while both
protected backends (kernel, pcap) held 100% availability throughout the
same attack.

A flood's traffic *shape*, specifically whether it elicits any real
response from the target, determines whether it can contend with that
target's own outbound content at all. A cap can be saturated on paper
while remaining functionally invisible to anything measuring the
resource the attack doesn't touch.

## Phases that rate limited and never blocked

In the 23 Dec 2026 benchmark `flashcrowd_attacker`, `all_three` and
`normal_attacker_mp_flood` took 500 to 630 rate limit actions and blocked no
address, while the firewall dropped more than 99 percent of the arriving
packets. The per-source block bar is `max(300, mean_r + 10 * sigma_r)` of the
sensor's learned rate. After a freeze escape and drift acceptance the sensor's
baseline had absorbed the attack (its rate boundary moved from 34 to 904 packets
per second), so the bar rose above every attacker's rate and only the aggregate
cap fallback acted. `enforcement` now takes a `block_rate_ceiling_pps` (default
1000) that caps the bar, and the Class-2 line prints the bar in force. The
24 Dec 2026 benchmark blocked 293 to 629 addresses in every attack phase on both
backends, with the bar at 1000 packets per second.

A learned threshold that follows the traffic needs an upper limit when it is
the only thing standing between an attack and a block.

## A new log field that a parser did not expect

V12 added `loss=` to the sensor's per-window debug line, and
`scripts/calibrate.py` matched the line with a fixed pattern that did not allow
it. Calibration then found no usable window and failed at its 30 minute limit in
both kernel runs of the 24 Dec 2026 benchmark, while the sensor itself ran
correctly. The unit tests of the sensor and of Stage 2 passed, because neither
parses that line. The pattern now treats the field as optional, and two tests
cover lines with and without it.

Any change to a log line that a script reads needs a search for the scripts that
read it, and a test with a real line.

## A verdict share above 100 percent

`scripts/analyze_live_benchmark.py` divided DDoS verdict log lines by anomaly
windows and reached 200 percent in the libpcap `overlap` phases. A window with
no attributable source logs both a `Class-2 window` line and an `Aggregate cap
fallback` line, and both were counted. The fallback line is no longer counted,
so one DDoS window is one verdict.

Detection consistency of 11 percent could not say whether the blocks had taken
effect or detection had lapsed. The report now splits the bins after the first
verdict into settled (no anomaly flag, traffic back under the boundary) and
lapsed (anomaly flagged, no verdict). Tests cover both.

The 24 Dec 2026 validation run confirmed it on both backends in the simulated lab
environment. In every phase where the attack is detected, DDoS verdicts match the
Stage 1 flagged windows within 3 at the phase edges and within 1 inside them (for
example 1,797 verdicts against 1,794 flagged windows, libpcap `attacker`), where
the old counting gave 200 percent. The edge difference is the few windows whose
Stage 1 flag and Stage 2 verdict fall either side of a phase boundary.

A ratio of counts from two sources needs a check that one event is one line.

## A confidence gate that depended on tree depth, and a labeler that scored nothing

At depth 3 the Random Forest's probability on live DDoS windows topped out near
0.86, so the 0.90 gate accepted 2.7% to 26% of them depending on the rows a run
saw. The depth sweep now also measures the share of held-out rows correct at the
gate and picks the simplest depth within the tolerance of the best share (depth
10 in the 2.2.0 retrain). On 24 Dec 2026, in the simulated lab environment, the
deployed forest put 95.0% of 49,881 captured DDoS windows at or above 0.90 and
the gate accepted 94.9% of them as DDoS. Of 8,278 windows the models doubted
(`anomalous_capture.csv`) the gate accepted 29.8%: 2,275 as Normal, 158 as Flash
Crowd and 36 as DDoS. The gate separates windows the models agree on from windows
they doubt. `scripts/measure_confidence_gate.py` repeats the measurement.

Measuring it exposed two faults, both fixed. `auto_label.py` always built the 14
column local frame, so with portable models every scoring call failed on the
feature names and the labeler wrote 0 rows (the gateway log ended each pass with
"Auto-labeled 0 row(s)"). It now builds the frame the models were trained on. And
the live path computed `rate_ratio` and `rate_z` without the 1 pps floor on
`mean_r` that training applies, so a quiet target (`mean_r` below 1 pps, about 18%
of training rows) got values the models never saw. Training, live scoring and the
labeler now share `portable_values`, and a test compares it with the training
function on the same inputs.

A model that loads is not proof that every path using it works. Each consumer of
a feature set needs a test with a model that rejects the wrong columns.

## A run whose phase boundaries stopped being recorded

In the v1.3.0 live benchmark, `phase_boundaries.tsv` stopped recording four
phases before the run ended, so for most of it nobody can say which phase
produced which verdict. The totals are intact, but the run cannot serve as a
detection accuracy result and its phase by phase breakdown cannot be rebuilt
from what was kept. Every run from 19 Dec 2026 records every phase boundary, and
the per phase figures are in [benchmark-backends.md](benchmark-backends.md). The
v1.3.0 write-up stays as a record of what that run measured; see
[benchmark-live-v1.3.0.md](benchmark-live-v1.3.0.md#system-health-recording-first-run).

A benchmark's own bookkeeping is part of its result. A run that loses its phase
boundaries part way has lost the thing that made its numbers interpretable, and
no later analysis can restore it.

## Calm traffic drawing single window verdicts

In the 20 Dec 2026 runs the TTL diverse Flash Crowd with TTL diverse Normal
traffic drew 308 and 352 DDoS verdicts in one phase, and the 23 and 24 Dec runs
showed 1 to 4 verdicts per benign phase with no record of where in the phase they
fell. The 22 Dec retrain added TTL diverse Normal and Flash Crowd sessions. The
24 Dec 2026 validation run (both backends, simulated lab environment) covered 14
benign phases and 6,153 windows. Sixteen verdicts fell mid phase (0.26%), each a
single window, and none was blocked. The three TTL crowd repeats per backend drew
2, 5 and 3 verdicts in 375 windows each (kernel) and 2, 0 and 3 in about 298
(libpcap). The other verdicts sit within 3 seconds of a phase edge, where the
previous flood is still draining or the next generators start early, and the
analyzer reports them apart (`--boundary-margin-secs`).

The 14 blocks in the kernel run's `normal_flashcrowd` phase fired in its first
second against 192.168.15.106 to .137, all aliases of the attacker host, so
neither pass blocked a benign source. A verdict in a calm phase did put rate
limit entries on the crowd's sources (156 to 326 per kernel TTL repeat). The
`ddos_ratelimit` cap is 50 packets per second and the crowd's sources send about
6, so the entries sit idle. No client probe ran in this run, so that effect is
inferred from the cap and not measured.

A per window classifier emits an isolated wrong window now and then. What
protects the traffic is the rule that a block needs two consecutive windows, and
the measured rate of those windows is the figure to watch.

## An Isolation Forest fitted on the traffic it was meant to flag

The Isolation Forest was fitted on all three labels pooled, so DDoS rows were part
of what it learned as ordinary. Leave One Session Out on the portable feature set
gave a held out DDoS recall of 29.4% at a 4.6% false positive rate. Log
compressing the heavy tails raised it to 32.2% and adding relative deltas lowered
it to 24.8%, so the features were not what held it back.
`train_isolation_forest.py` now fits on the Normal and Flash Crowd rows only, and
the DDoS rows choose `contamination` on sessions held out of each fit. On the
gateway's 127,733 row training set it selects 0.04: a held out DDoS flag rate of
53.2% and a benign rate of 4.4%.

The same change settled the sigma floor mismatch between the training set and the
deployed floors, which had the pooled forest flagging 100% of the gateway's live
Normal and Flash Crowd windows. The portable feature set carries no absolute sigma
columns. On 24 Dec 2026 in the simulated lab environment the deployed forest
flagged 0.0 to 0.6% of windows in each of 14 benign phases (5 of 6,153 windows
overall), and 87.6% of the 29,845 DDoS verdict windows in the gateway's
`ddos_capture.csv`. `scripts/measure_if_flags.py` repeats the second measurement.
It flagged none of the randomized source spoof windows, which the known gaps list
as open.

An unsupervised detector has to be fitted on what it should call ordinary.
Whatever shares the fit becomes ordinary.

## A calibration guard that only ran when asked to write

The benchmark calls `calibrate.py` without `--apply` and applies the floors
through its own helper, so the refusal on a biased sample, which lived inside the
`--apply` path, never ran. In the 24 Dec 2026 kernel run target 10.0.0.3 spent 41%
of its sample flagged and its floors were applied anyway. Across the two backends
the calibration table showed flagged shares of 0.0 to 41.4% per target and rate
floors of 4.0 to 7.7, so one run's floors cannot be trusted without the share.

`calibrate.py --strict` now refuses a biased sample without `--apply` (exit 3) and
the benchmark passes it. Live check on the gateway, 25 Dec 2026, simulated lab
environment: with a randomized source flood running during sampling, targets
10.0.0.2 (83%) and 10.0.0.4 (41%) exceeded the 25% limit, the script refused with
exit 3, and `tuning.env` was unchanged. Unit tests cover the same path.

A safety check belongs on the code path that decides, not on the flag that
happens to write.

## A host loop that read its own host list

The network path shift stage applied `netem` to the generator hosts with a
`while read` loop over the host list. `run_remote` called `ssh` without `-n`, so
the first `ssh` read the rest of the list from standard input and only the first
host was shaped. In the 24 Dec 2026 validation run the attacker host was shaped by
hand, so that run did not show the stage working unaided.

`run_remote` now passes `-n`, and a stub of the loop confirmed both hosts run.
Live check, 25 Dec 2026, simulated lab environment: the benchmark applied `netem`
(40 ms delay, 10 ms jitter, 0.5% loss) to the crowd host and the attacker host
with no manual help, and removed it afterwards. Under the shift the attack phase
drew 815 verdicts and 280 blocks on the kernel backend and 917 verdicts and 295
blocks on libpcap. The Normal plus Flash Crowd phase drew 2 and 1 single window
verdicts and no blocks. One run per backend.

Any command run inside a loop that reads standard input needs its own input
closed.

## Per window enforcement that cost a process per source

Under a randomized source flood Stage 2's handoff latency reached 10,285 and 55,026
ms in the 24 Dec 2026 kernel run, because Tier 3 and Tier 4 started one `ipset`
process, read the local address and whitelist files, and committed one database
transaction for every source in every window. `ratelimit_ips` now makes one
`ipset restore`, one transaction and one log line per window, and still honours the
10 second cooldown. Live check, 25 Dec 2026, simulated lab environment: handoff
latency in the spoof phases was 130 to 380 ms mean on both backends, and one
"later windows queue" warning appeared in the whole run. A per item side effect in a
per window loop is a cost that scales with the attack.

## A trainer that ran from the deployed copy

The retrain on the gateway promoted a Random Forest and a second model but refused
the Isolation Forest (13.3% held-out DDoS outlier rate against 57.1% deployed). The
cause was `scripts/train.sh` running the trainers from `/opt/flod/stage2`, a copy
older than the checkout. After `update.sh` copied the new trainer the Isolation Forest
was promoted (held-out DDoS flag rate 49.8%, benign 4.5%). Run `update.sh` before a
retrain that follows a trainer change.

## A baseline that learned the flood and raised the block bar

After more than 400 consecutive flagged windows the Stage 1 baseline accepts current
traffic as normal. In the 25 Dec 2026 run that lifted the Stage 2 per source block bar
to 7,439 to 10,637 pps, and the multi-port flood phases drew 0 blocks (the 24 Dec run
drew 224 and 252). A rate limit on how fast the bar rises let a long attack creep it
up instead. The bar is now held while Stage 1 has the target flagged
(`block_bar_max_rise_ratio` 1.0) and follows the learned value when calm, and the
calm rate takes only unflagged windows. Live check, kernel backend, one run: 276 and
315 blocks in the two multi-port flood phases. A limit on how fast a value may change
needs a condition for when it applies.

## Merged detection and a fixed interface limit

V15 merged every ingress interface into one window per protected host, and capped the
list at 32 per side. Two worries followed: a busy interface could thin out an attack on
another, and the cap was arbitrary. `scripts/validate_v15_isolation.sh` measured the
first in the simulated lab environment on both backends: with the attack on one
interface and legitimate traffic on the other, in both directions, 98% to 100% of
attack seconds were flagged with the first flag within 1 s, no false flags in the
lead-in or in a run with legitimate traffic only, and legitimate clients stayed
reachable. The final run passed 24 of 24 checks. Three faults in the script itself
took several reruns to find: the warm-up ran the kernel backend whichever backend
was under test, a 5 minute baseline was too young for the generators' rate, and the
generators' start-up burst (about 60 s) was counted as false flags. The legitimate
load in that lab is light (about 13 requests a second), so the evidence covers an
attack against light legitimate traffic on the other interface. Merged detection was
not diluted. What was missing was attribution: the merged window said an attack was
under way but not which door it came through. Each ingress interface now keeps its own
rate baseline and is reported above its normal, and the first version of that check
failed because a freshly started sensor needed two minutes to learn the baseline, so
the baselines are saved with the others and survive a restart. The limit is the
`--max-interfaces` setting (1 to 256 per side), and the interface report grew to
version 2 with 64 byte records so it can carry the baseline. A 1,024 per side ceiling
was rejected before release because it would have overflowed the 16 bit payload length.

## Empty windows in the entropy baseline

A window with no traffic reads entropy 0.0. The sensor fed that value into the entropy
baselines, so every idle stretch pulled the mean down (0.97 to 0.66 in one capture) and
widened the spread until the lower floor went negative and the check could no longer
fire. The dashboard and report floors were clamped at 0 in 2.8.1, which hid the symptom.
The first 2.8.2 fix covered only the windows after warm-up. A validation run showed a
baseline mean of 0.57 to 0.64 after warm-up, against about 0.97 for busy traffic,
because the warm-up windows had still taught the zeros. Warm-up now skips them as well,
and `--warmup-max-windows` ends warm-up for a target that stays idle. The validation
(`scripts/validate_empty_windows.sh`, 5 of 5 checks in the simulated lab environment)
holds the mean at 0.967 to 0.973 through 7 idle minutes, and the check that the mean
stays at or above 0.80 is the one that exposes the warm-up gap. The script later gained
a capture mode, an idle cold start, a low rate scenario and a detection comparison, and
passed on both backends (the comparison 5 of 5 on kernel and on libpcap). The first two runs of
that script failed in the result step: a heredoc replaced the piped input of the
program that read it, so it saw nothing. A clamp on a displayed value is a fix for the
display, and the stored numbers need their own check.

## Patch releases that carried a feature

The versioning rule is that a feature is a minor bump and a fix is a patch. An audit of
the changelog on 25 Dec 2026 found five patches with an "Added" section: 1.6.1 (a
latency log line and the benchmark script), 1.14.3 (security headers), 1.15.1 (a pinned
model signing key), 1.15.2 (a log retention setting and a CI workflow) and 2.0.1 (a lab
prepare script and boot service). The security headers belong to the third of three
security fix releases, so 1.14.3 stays a patch; the other four became minor releases.
That pushed every later release up a number, so 27 tags were renumbered the same
day. Each new tag points at the same commit as the old one and carries the original tag
time, so every release keeps its publish date and its place in the timeline. The
`models-*` releases named after a code version moved with it (`models-1.14.0` to
`models-1.15.0`, `models-2.1.0` to `models-2.2.0`, `models-2.3.0` to `models-2.4.0`).
The commit behind each renamed tag still has its old number in `version.json`, and each
release's notes and changelog entry use the new number and the publish date.

| Old number | New number | Published |
|-|-|-|
| 1.6.1 | 1.7.0 | 2026-09-20 |
| 1.7.0 | 1.8.0 | 2026-09-25 |
| 1.8.0 | 1.9.0 | 2026-09-25 |
| 1.8.1 | 1.9.1 | 2026-09-25 |
| 1.8.2 | 1.9.2 | 2026-09-29 |
| 1.9.0 | 1.10.0 | 2026-12-14 |
| 1.10.0 | 1.11.0 | 2026-12-14 |
| 1.11.0 | 1.12.0 | 2026-12-16 |
| 1.12.0 | 1.13.0 | 2026-12-20 |
| 1.13.0 | 1.14.0 | 2026-12-20 |
| 1.14.0 | 1.15.0 | 2026-12-20 |
| 1.14.1 | 1.15.1 | 2026-12-21 |
| 1.14.2 | 1.15.2 | 2026-12-21 |
| 1.14.3 | 1.15.3 | 2026-12-21 |
| 1.15.0 | 1.16.0 | 2026-12-21 |
| 1.15.1 | 1.17.0 | 2026-12-22 |
| 1.15.2 | 1.18.0 | 2026-12-23 |
| 1.15.3 | 1.18.1 | 2026-12-23 |
| 1.16.0 | 1.19.0 | 2026-12-23 |
| 2.0.1 | 2.1.0 | 2026-12-23 |
| 2.0.2 | 2.1.1 | 2026-12-23 |
| 2.1.0 | 2.2.0 | 2026-12-24 |
| 2.2.0 | 2.3.0 | 2026-12-24 |
| 2.3.0 | 2.4.0 | 2026-12-25 |
| 2.4.0 | 2.5.0 | 2026-12-25 |
| 2.4.1 | 2.5.1 | 2026-12-25 |
| 2.5.0 | 2.6.0 | 2026-12-25 |

The rule is checked against the changelog section before every tag.

## Renumbering by intent, 29 Dec 2026

The rule was then tightened: the bump follows what a release sets out to do, so a
release that fixes something is a patch even when the fix added a flag or a script.
Under it, 33 more tags were renumbered on 29 Dec 2026, by the same method (same commit,
original tag time, release notes and changelog entry updated). 2.3.0 (behaviour change)
stays a minor, and 1.19.0 (now 1.17.0) stays a minor because it added dashboard panels
and a validation script beside its security fixes.

Some of the earlier numbering was wrong, and this section records it. The code inside a
renumbered tag, and the changelog as it stood at that tag, can show the number the
commit was built with. The changelog on `master` and every release page use the
corrected number, and the "Changelog entry" link on a release page opens the right
section. The one lasting mismatch is `version.json` at the commit behind a renumbered
tag, which can differ from the release number for every tag in the table below. The
release number is the version. From 2.8.1 on, `version.json`, the tag and the changelog
entry agree.

| Number before | Number now | Published |
|-|-|-|
| 1.7.0 | 1.6.1 | 2026-09-20 |
| 1.8.0 | 1.7.0 | 2026-09-25 |
| 1.9.0 | 1.8.0 | 2026-09-25 |
| 1.9.1 | 1.8.1 | 2026-09-25 |
| 1.9.2 | 1.8.2 | 2026-09-29 |
| 1.10.0 | 1.9.0 | 2026-12-14 |
| 1.11.0 | 1.10.0 | 2026-12-14 |
| 1.12.0 | 1.11.0 | 2026-12-16 |
| 1.13.0 | 1.12.0 | 2026-12-20 |
| 1.14.0 | 1.13.0 | 2026-12-20 |
| 1.15.0 | 1.14.0 | 2026-12-20 |
| 1.15.1 | 1.14.1 | 2026-12-21 |
| 1.15.2 | 1.14.2 | 2026-12-21 |
| 1.15.3 | 1.14.3 | 2026-12-21 |
| 1.16.0 | 1.15.0 | 2026-12-21 |
| 1.17.0 | 1.16.0 | 2026-12-22 |
| 1.18.0 | 1.16.1 | 2026-12-23 |
| 1.18.1 | 1.16.2 | 2026-12-23 |
| 1.19.0 | 1.17.0 | 2026-12-23 |
| 2.4.0 | 2.3.1 | 2026-12-25 |
| 2.5.0 | 2.3.2 | 2026-12-25 |
| 2.5.1 | 2.3.3 | 2026-12-25 |
| 2.6.0 | 2.4.0 | 2026-12-25 |
| 2.7.0 | 2.5.0 | 2026-12-27 |
| 2.8.0 | 2.5.1 | 2026-12-27 |
| 2.9.0 | 2.6.0 | 2026-12-27 |
| 2.9.1 | 2.6.1 | 2026-12-27 |
| 2.10.0 | 2.7.0 | 2026-12-28 |
| 2.10.1 | 2.7.1 | 2026-12-28 |
| 2.11.0 | 2.8.0 | 2026-12-28 |

The `models-*` releases followed: `models-1.15.0` is now `models-1.14.0`, `models-2.4.0`
is `models-2.3.1` and `models-2.10.0` is `models-2.7.0`.
