# Live Benchmark: Kernel and libpcap Backends

`scripts/benchmark_live.sh` runs the seven phase traffic set once per capture
backend in a single session, then `scripts/analyze_live_benchmark.py` reports
each run and compares the two. It answers a question the earlier live
benchmark left open: the kernel (XDP and TC) and libpcap backends detect the
same traffic the same way, but how do they differ in throughput, CPU, latency,
and how they behave when switched?

All runs happen in my simulated lab environment. The figures describe that
environment. Other networks, other hardware, and other traffic mixes may
produce different numbers.

Status: three sessions ran on 2026-09-19 in the simulated lab environment
(10:30 to 12:30, 14:11 to 16:14 and 22:22 to 00:32 UTC), one run per backend each,
and a kernel rerun followed on 2026-09-20. The second session and the clean pair
(the third session's libpcap run and the 2026-09-20 kernel run) are the reliable
comparisons, and the last sections of this page describe them. One run per backend
means nothing here shows how much a figure moves between identical runs.

## Running it

The victim needs its extra target addresses and listeners, and the crowd and
attacker hosts need their source addresses, before a run. Run
`bash scripts/prepare_benchmark_lab.sh` once: it installs the boot service
`lab/vm/flod-lab-aliases` on the lab hosts (enabled at boot, so a restart brings
the addresses back by itself) and checks every target answers.

```bash
cp scripts/benchmark_live.example.env my-benchmark.env
# edit my-benchmark.env: gateway, generator hosts, SSH keys, targets,
# INGRESS_IFACE and EGRESS_IFACE
bash scripts/benchmark_live.sh my-benchmark.env
```

Stage 2 on the gateway needs this release's code, or the latency figures stay
empty (see [Stage 2 latency](#stage-2-latency)). The variables that control the
comparison:

| Variable | Default | Meaning |
|-|-|-|
| `CAPTURE_MODES` | `kernel pcap` | Backends to run, in order. Each gets the full seven phase set. |
| `RUNS_PER_MODE` | `1` | Repeats per backend. Two or more adds a run to run spread to the report. |
| `NORMAL_VARIANTS`, `FLASHCROWD_VARIANTS`, `ATTACK_VARIANTS` | empty | Named variants of each traffic class. See [Traffic variety](#traffic-variety). |
| `ATTACK_SWEEP_SECS` | `0` | Seconds each attack type runs alone, and again with Normal traffic, after the seven phases. 0 skips the sweep. |
| `COVERAGE_SECS` | `0` | Seconds each Normal and Flash Crowd coverage phase runs, after the attack sweep. 0 skips the coverage sweep. |
| `NORMAL_COVERAGE_VARIANTS`, `FLASHCROWD_COVERAGE_VARIANTS` | empty | Normal and Flash Crowd types the coverage sweep runs, each defined as a variant of its class. |
| `ATTACK_SOURCE_FILE`, `ATTACK_SOURCES_MIN`, `ATTACK_SOURCES_MAX` | empty, `30`, `40` | The run counts the addresses in this file on the attack host and stops outside the range. |
| `IDLE_INGRESS_MAX_PPS` | `300` | Before anything runs every generator is stopped, and the run refuses to start if the ingress interface (`INGRESS_IFACE`) carries more than this many packets a second. |
| `CALIBRATE`, `CALIBRATE_WINDOWS`, `CALIBRATE_TIMEOUT_MINS` | `off`, `1000`, `30` | Runs `scripts/calibrate.py` during each run's warm-up stage. `off`, `measure` or `apply`. See [Calibration](#calibration-during-the-warm-up-stage). |
| `FIREWALL_SELECTION` | empty | Firewall backends Stage 2 enforces through during the run: `all` (every usable backend at once), `auto` or names such as `nftables,xdp`. The gateway's own choice is saved before the run and restored when it ends, including after an interrupted run. Empty keeps the gateway's choice. |
| `LATENCY_PROBE_TARGET`, `LATENCY_PROBE_HOST`, `LATENCY_PROBE_INTERVAL_SECS` | empty, `NORMAL_HOST`, `0.2` | Turns on the packet latency probe. See [Packet latency through the gateway](#packet-latency-through-the-gateway). |
| `LIMIT_STEPS_PPS`, `LIMIT_PROFILES`, `LIMIT_PAYLOAD_<profile>`, `LIMIT_STEP_SECS`, `LIMIT_GAP_SECS`, `LIMIT_START_CMD`, `LIMIT_STOP_CMD`, `LIMIT_HOST`, `LIMIT_HOST_2` | empty, `small large`, `0` and `1400`, `30`, `20` | Turns on the gateway limit ladder. See [Gateway limit ladder](#gateway-limit-ladder). |
| `REMOTE_DIR` | `/root/.flod_benchmark` | Root only directory on the gateway for the helper scripts and their output. |
| `INGRESS_IFACE`, `EGRESS_IFACE` | empty | Interfaces whose kernel counters the sampler reads. Empty skips the interface figures. |
| `EXTRA_EGRESS_IFACES` | empty | Space separated interfaces the sensor must measure on egress in addition to `EGRESS_IFACE`. Each run adds one `--egress-interface` flag per name, and the sensor's victim list is set to `TARGET_IPS` (a victim list overrides the deployed victim subnet, so `TARGET_IPS` must name every target, including any behind the extra egress interface). The sampler adds `<name>_tx_*` columns and `run_info.txt` records `extra_egress_ifaces`. |
| `EXTRA_INGRESS_IFACES` | empty | Space separated interfaces the sensor must capture in addition to `INGRESS_IFACE`. Each run adds one `--interface` flag per name to the sensor's tuning line and restores it afterwards, skipping a name the service unit already lists because the sensor refuses a repeated interface. The idle check and the counter sampling cover them too, and `run_info.txt` records `extra_ingress_ifaces`. |
| `BASELINE_DIR` | `/var/lib/ddos_stage1` | Where each run's own baseline file lives. |

A run takes the warm-up (up to `WARMUP_TIMEOUT_SECS`, 900 by default), the
calibration when it is on (up to `CALIBRATE_TIMEOUT_MINS`, plus a second warm-up
if the floors are applied), 1,050 seconds of phases at the default durations,
the switch, and the attack type sweep when it is on. With five attack types at 90 seconds alone, 90 seconds
with Normal traffic and a 30 second gap each, the sweep adds another 1,050
seconds. Two backends take between one and a half and two hours.

Each session writes to `benchmark-live-results/session_<UTC time>/`, with one
directory per run (`kernel_run1`, `pcap_run1`) and a `report.txt` and
`results.json` for the session. Nothing is overwritten between sessions. A run
directory holds the sensor and Stage 2 logs, the phase boundaries, the samples,
the firewall counters, `traffic_variants.tsv` (which variant of each class ran
in each phase) and `run_info.txt` (including the source address counts).

## What happens on the gateway

For each run the script:

0. Before anything else, takes a lock in the output directory, refuses to start
   while a benchmark sampler runs on the gateway, stops every generator, and
   requires the ingress interface to stay under `IDLE_INGRESS_MAX_PPS`.
1. Empties `ddos_blocklist` and `ddos_ratelimit` and restarts Stage 2. A block
   lasts an hour, so without this a later run would start with the earlier
   run's sources already blocked.
2. Stops Stage 1, appends `--capture-mode <mode>` and a per run
   `--baseline-path` to `FLOD_TUNING` in `/etc/ddos_stage1/tuning.env`, and
   starts it again. The sensor takes the last value given for a flag, so the
   unit file stays untouched, and each backend learns its own baseline from
   scratch (the run's baseline file is deleted at the switch, so an earlier
   session's baseline is never restored). The live baseline file is left
   alone.
3. Verifies the switch (unit active, the capture backend the sensor logged,
   whether an XDP program is attached, both ipsets present).
4. Starts Normal traffic and waits for warm-up. This is the warm-up stage,
   recorded as its own phase, `warmup`, so the `normal` phase that follows holds
   only steady state.
5. When calibration is on, runs `calibrate.py` under that Normal traffic
   (see below).
6. Runs the seven phases: Normal, Flash Crowd, Attacker, Normal plus Flash
   Crowd, Normal plus Attacker, Flash Crowd plus Attacker, all three.
7. When the sweep is on, runs each attack type alone and then with Normal
   traffic (see below).

After the last run it restores the original `tuning.env` byte for byte,
restarts the sensor in its original mode, and verifies that too. An exit trap
does the same if the script is interrupted, and the report labels that as an
emergency rollback.

The traffic comes from the simulated lab environment's generator machines:
Locust for Normal, a curl loop for Flash Crowd, and hping3 based scripts for
the attacks. The attacker and flash crowd machines each carry sub-interfaces
with about 100 addresses, and Locust runs 100 users.

## Calibration during the warm-up stage

The sigma floors that Stage 1 uses are a property of the network, and
`scripts/calibrate.py` measures them from the sensor's own window log under
Normal load. With `CALIBRATE` set, each run does that inside its warm-up stage,
after the sensor has warmed up and before any measured phase, so the floors in
force during the phases match the Normal traffic of that run and the result is
part of the record.

`calibrate.py` runs on the gateway with `--auto-debug` (which turns on the
per-window debug logging it reads, then turns it off again) and `--partial`
(which uses whatever it collected if the timeout arrives). The benchmark only
lets it measure. It never lets `calibrate.py --apply` write `tuning.env`,
because that replaces the whole file and would drop the capture mode and the
per run baseline path the benchmark set. Instead:

- `measure` records what calibration derived and leaves the floors already in
  force.
- `apply` also adds the derived floors to the end of the sensor's tuning line
  (the sensor takes the last value for a flag), restarts the sensor, times
  that restart, and waits for the baseline again before the phases start.
- If calibration fails or finds no usable windows, the run continues with the
  floors already in force and the report says so.

The debug logging is off again before the phases begin, so it never affects the
measured CPU or throughput. If the script is interrupted mid calibration, the
rollback removes the debug drop-in it left behind, unless that drop-in was there
before the benchmark started.

Each backend calibrates on its own. With `apply` the two backends can end up
with different floors, so their phases then run under different thresholds. The
report shows the floors side by side and says so when they differ by more than
10%. Use `measure` to keep the floors identical across backends. Each run
records `calibration.txt`, `calibration.log` (the tool's own output) and, for
`apply`, `calibration_apply.txt` (the tuning line before and after, and the
restart timing).

Calibration needs clean Normal windows on every protected host. A host that
receives no Normal traffic never reaches the requested count, and the run
continues on the partial sample.

## Traffic variety

Running one Normal pattern, one Flash Crowd pattern and one attack in every
phase and every run would only show that the model handles that traffic. Each
class can list named variants instead. In the lab configuration:

| Class | Variants |
|-|-|
| Normal | `baseline` (smooth browsing) and `bursty` (short bursts and long idle gaps) |
| Flash Crowd | `even` (every source at a similar rate) and `hot` (one source far above the rest) |
| Attack | `mixed` (distributed, SYN, UDP and ICMP in turn, jittered), `shapeb` (distributed, about 70% UDP and 30% SYN, jittered), `syn_flood` (distributed SYN, unpaced), `mp_flood` (distributed SYN, UDP and ICMP, unpaced) and `single_mp` (one source address, all protocols, jittered) |

Each time a class starts, the next variant in its list is used, offset by the
run number, so the phases differ from each other and run 2 differs from run 1.
Both backends see the same sequence for the same run number. The report shows
which variant every phase ran.

The attack type sweep covers every attack variant on every run whatever the
rotation lands on. For each type the script stops all traffic, empties both
ipsets, restarts Stage 2 and waits `TYPE_GAP_SECS`, then runs the attack alone
and then with Normal traffic added. A block lasts an hour, which is why the
reset comes first: without it, one type's blocks would shorten the next type's
time to first block.

## Coverage sweep

The capture campaigns generate more traffic types than the seven phases and the
attack sweep ran. With `COVERAGE_SECS` above 0 the benchmark runs the same
scenarios, each as its own phase on both backends:

| Phase | Traffic | Types |
|-|-|-|
| `covnormal_<type>` | Normal alone | `mix_sparse`, `mix_moderate`, `mix_bursty`, `mix_steady` (the four `normal_mix` profiles) |
| `covcrowd_<type>` | Flash Crowd alone | `nat_crowd`, `nat_dense`, `wide_surge` |
| `covmixed_<type>` | Flash Crowd with Normal added | the same three |

The attack types the campaigns generate join the attack sweep through
`ATTACK_SWEEP_VARIANTS`: `low_slow`, `pulse`, `proto_shift`, `fixed_port`, `fp_chaos`,
`conc_flood`, `conc_low` and `slowloris`, next to the existing `mp_flood` and the three
forged source types. The generators are the ones in `traffic-gen/scenarios`, already
installed on the attack and crowd hosts by the capture campaigns. Every DDoS verdict in
a coverage phase is a false positive, and the report counts how many coverage phases
produced one. The set of traffic types lives in the config, so a type added to the
campaigns is added to the benchmark the same way: a start command, a description and a
name in the list. A phase name uses at most 20 characters of lowercase letters, digits
and underscores.

The report also lists every ingress interface the sensor reported above its own normal in
each phase ("Interfaces above their own normal"). The figure comes from the sensor log
and matches the Interfaces page and the PDF report.

## Source addresses and entropy

The attack's spread of source addresses decides how far its entropy sits from
Normal and Flash Crowd traffic. A distributed attack that used as many
addresses as the Normal generators would look the same on that axis. Before
anything runs, the script counts the addresses in `ATTACK_SOURCE_FILE` on the
attack host and stops if the count is outside 30 to 40 (the lab attacker
currently holds 35). The counts are recorded in each run.

For every phase the report also shows which signal flagged the anomaly windows
Stage 1 forwarded: rate only, entropy only, or both, the share that involve
entropy, the mean entropy and the mean share of the busiest source. Stage 1
forwards only flagged windows and heartbeats, so these figures describe the
flagged windows and are not a sample of all traffic.

## What is measured

| Figure | Definition and source |
|-|-|
| Throughput | Packets per second and Mbit/s at the ingress interface, from `/sys/class/net/<iface>/statistics`, the same counter for both backends. Also packets per second seen by the capture backend (`raw_captured` for libpcap, `ingress` for the kernel backend). |
| Throughput under attack | The same figures during the four attack phases, plus egress packets per second: what still leaves the gateway. |
| Per interface readings | With more than one ingress interface, the sensor's `Interface readings` log lines (one in five reports, at info level) give per phase the median packets per second of each ingress interface and its share of the ingress total. Runs without those lines omit the section. |
| Packet drops | At capture (unparseable, non-IP, and truncated frames for libpcap, map drain errors for the kernel backend), at the interface (`rx_dropped`, `rx_errors`), and by the firewall (packets matched by the DROP rules on the two ddos ipsets, from `iptables` counters read at each phase boundary). |
| CPU | Per service from `/proc/<pid>/stat`, and system wide from `/proc/stat`: busy, in the kernel, and in softirq. The kernel backend counts packets in XDP under softirq, which no per process figure attributes to Stage 1, so the system wide figures carry the comparison. |
| Context switches | Voluntary and involuntary per service, summed over its threads from `/proc/<pid>/task/*/status`, and system wide from `/proc/stat`. |
| Memory | Resident set size per service. |
| Packet latency through the gateway | Round trip time of ICMP probes from a generator host to a target behind the gateway, per phase: mean, p50, p95, p99, maximum, jitter and loss. |
| Gateway limits | Per ladder step: interface packets per second and Mbit/s, capture backend packets per second, NIC drops, system CPU, probe latency and loss. Per profile: the peak rates and the highest loss-free step. |
| Inference latency | Stage 2's own timing of building the feature frame and running the RandomForest, and the Isolation Forest where it applies, for one window. |
| Window handoff latency | From the sensor's window close timestamp to Stage 2 receiving the vector. |
| Enforcement latency | The time one block or rate limit call takes, and the time from window close to the rule being in place. |
| Attack types and variants | Every phase lists the variant of each class it ran. The attack types section compares the backends on each type alone and with Normal traffic: DDoS verdicts, time to first block, detection consistency, and the entropy figures above. |
| Attack to drop | From the start of an attack phase to the first anomaly flag, the first DDoS verdict, the first block, and the first rate limit. Only the first two attack phases start the generator from off, so only they report it. |
| Detection consistency | Each phase is split into 10 second bins. In a benign phase, the share of bins with no DDoS verdict. In an attack phase, the share of bins holding a DDoS verdict from the first detection onward. The report also lists whether the two backends agree on each phase, and with `RUNS_PER_MODE` above 1, the spread between repeated runs. |
| Calibration | For each run: the outcome, how long it took, the per target clean windows, flagged share, mean and peak rate and derived floors, the floors recommended for all targets, the tuning line before and after, the restart time to apply them, and the time until the baseline was back. The comparison shows the recommended floors and the mean rate per target for each backend. |
| Downtime | From the request to stop the sensor to capture attached (for the kernel backend, the XDP attach line) and to the first capture status line. The status line is logged every 5 seconds, so that figure is coarse. |
| Rollback time | The same two measurements after restoring the original configuration, with the outcome of the restore and of the verification checks. |

### Stage 2 latency

Stage 2 logs one summary line every 30 seconds (`LATENCY_LOG_INTERVAL_SECS`,
0 turns it off):

```
Latency: summary | interval_secs=30 | handoff_n=30 handoff_mean_ms=0.412 handoff_p95_ms=0.900 handoff_max_ms=1.300 | inference_n=30 ... | enforcement_n=0 | window_to_rule_n=0
```

The report merges the intervals inside each phase. Means are weighted by sample
count. Percentiles cannot be merged exactly, so the p95 shown is the worst
interval's p95 and the maximum is the largest seen.

## Packet latency through the gateway

Stage 2 latency (above) times work inside the service. The probe times what a
packet experiences. With `LATENCY_PROBE_TARGET` set to an address behind the
gateway, `scripts/benchmark_latency_probe.sh` runs on `LATENCY_PROBE_HOST` for the
whole run and sends one ICMP echo at a time every `LATENCY_PROBE_INTERVAL_SECS`.
The run fetches `probe_rtt.csv` and records the probe host's clock offset from the
gateway (measured at the start, accurate to about a second) so each probe lands in
the right phase. The report adds mean, p50, p95, p99, maximum, jitter and loss per
phase and puts mean, p95, jitter and loss in the backend comparison. A probe that
gets no answer within one second counts as lost. The attack phases also show how
much the firewall's drops and the load itself add to the delay a legitimate packet
sees.

## Unprotected control and victim metrics

A protected run shows what the gateway decided. It does not show whether the
attack would have hurt a victim without the gateway, so every figure the gateway
produces has nothing to compare against. `CAPTURE_MODES="off kernel pcap"` adds an
unprotected control run in front of the protected ones. In an `off` run the
gateway stops Stage 1 and Stage 2, empties both ipsets and keeps forwarding as a
plain router (`ip_forward` is checked), then runs the same phases with the same
traffic variants. The gateway cannot be switched off completely, because it is the
only route to the victims. The run directory is named `unprotected_run1`, and the
existing gateway report skips it, since there is no sensor to report on. Rollback
restores the original configuration and restarts both services as for any run.

Every run, protected or not, can record what each device and client experienced:

- `scripts/benchmark_host_sampler.sh` runs on the gateway (`HOST_SAMPLE_GATEWAY`)
  and on each host in `HOST_SAMPLE_LABELS`. It reads `/proc` once per
  `HOST_SAMPLE_INTERVAL_SECS` and records CPU time (user, system, softirq, iowait,
  steal), context switches, load, memory, TCP, UDP, ICMP and IP counters (new
  connections, failed attempts, resets, retransmits, discards, forwarded packets),
  listen queue overflows and drops, SYN cookies, socket counts, connection tracking,
  and per interface bytes, packets, errors and drops in each direction.
- `scripts/benchmark_client_probe.sh` runs on `CLIENT_PROBE_HOST` and requests each
  URL in `CLIENT_PROBE_URLS` in turn. Each request logs whether it succeeded, the
  connect, first byte and total times, the bytes received and the transfer speed. A
  timeout or refusal counts against availability. A small page measures latency and
  a larger file measures bandwidth.
- The ICMP probe described above keeps measuring round trip time and loss.

`scripts/analyze_victim_metrics.py` writes `victim_report.txt` and
`victim_results.json` at the end of the session. Each phase lists the client view
(requests per second, success, timeout, refused and server error shares, latency
p50, p95, p99 and maximum, connect and first byte times, goodput), the ICMP figures,
and for every host the per interface bandwidth and packet rates plus the counters
above as rates. The comparison puts the unprotected and protected runs side by side
per phase and ends with a verdict: an attack phase counts as degrading a victim
when the success rate drops by 5 points, p95 latency reaches twice the run's own
Normal phase, victim CPU is busy for 80 percent or more, or the victim drops
connections at its listen queue. Those four thresholds are starting points, not
proven values, and can be changed with `--availability-drop`, `--latency-factor`
and `--cpu-busy`. If no attack phase degrades the unprotected victim, the report
says the attack is too weak to show what the gateway prevents.

A run against a resource-constrained victim (a 30%-of-one-core CPU cap,
a permanent 1mbit bandwidth cap on its own NIC, and an attack that
elicits a real response per packet rather than a pure one-directional
flood; see `docs/lessons-learned.md` for why the attack shape mattered
here) showed this working end to end: the unprotected victim's
availability fell from 100% to 0.0% in every attack phase, CPU busy
93-96%, while both protected backends held 100% availability throughout
the same attacks, with victim-received packet rates cut from
30,000-33,000 pps down to 159-576 pps.

Host clocks differ, so each host's offset from the gateway is measured when its
sampler starts (accurate to about a second) and applied when samples are placed in
phases. The probes and samplers add some traffic and load of their own, which is
the same in every run. The victim in the simulated lab environment is a single vCPU
machine, so figures from it describe that environment only.

## Gateway limit ladder

With `LIMIT_STEPS_PPS` set, each run ends with a ladder after the standard phases
and the sweep. For every profile in `LIMIT_PROFILES` and every rate in
`LIMIT_STEPS_PPS`, `LIMIT_START_CMD` runs on `LIMIT_HOST` (and `LIMIT_HOST_2`, which
splits each step's rate) for `LIMIT_STEP_SECS`. `max` is an unpaced flood. A profile is
a payload size: `small` (no payload) finds the packets per second limit and `large`
(1,400 bytes) the bandwidth limit. Before each step both ipsets are emptied and
Stage 2 restarts, then the script waits `LIMIT_GAP_SECS`, so one step's blocks do not
change the next. `scripts/benchmark_limit_flood.sh` is a generator for it
(hping3 SYN packets from several workers, spoofed from the source file). The ladder
pushes the gateway as hard as the generators can and the sensor sees the flood as
an attack, so run it only on a lab gateway.

Each step is a phase named `limit_<profile>_<pps>` and is measured like any other,
and `limits.tsv` records the ladder. The report lists every step and, per profile:

- **Peak:** the highest interface packets per second, Mbit/s in and out, and
  capture backend packets per second over the ladder.
- **Highest loss-free step:** the last step of the unbroken run of loss-free steps
  from the bottom of the ladder. A step is loss-free when the NIC reports no rx drops
  or errors, the capture backend saw at least 99% of the interface's packets
  (`--zero-loss-capture-pct`) and at most 1% of probes were lost
  (`--zero-loss-probe-pct`). Both thresholds are starting points, not proven values.
- **First step with loss** and the reason.

The backend comparison puts the peak and loss-free figures side by side. The
ladder has not run yet in the simulated lab environment, so this page holds no
limit figures.

## Recording packets

Set `RECORD_PCAP=1` to save the traffic of each run for later replay. The script starts
`tcpdump` on the gateway on the ingress interfaces only (`INGRESS_IFACE` and
`EXTRA_INGRESS_IFACES`), under `REMOTE_DIR/pcap_<mode>_run<n>`. Files rotate every
`PCAP_ROTATE_SECS` seconds (default 300) or `PCAP_FILE_MB` megabytes (default 100) and are
gzipped as they close. Each packet keeps its first `PCAP_SNAPLEN` bytes (default 256).

`MAX_PCAP_MB` (default 1500) caps the whole recording on the gateway, which has limited disk:
a watcher stops every recorder when the folder reaches it and writes `capped.txt`. At the end
of the run the folder is copied into the run directory as `pcap/`, together with
`phase_manifest.tsv` (phase, start epoch, end epoch, capture mode, built from
`phase_boundaries.tsv`), and removed from the gateway. Only the recorders the script started
are stopped, by PID. A recording that cannot start or be copied is logged and never fails
the benchmark. All values are whole numbers and are checked before anything runs.

### Replaying a recording

`bash scripts/replay_pcap_phases.sh <run folder> [phases]` plays the recorded packets of
chosen phases back into the gateway and compares the verdicts with the recorded run. It
cuts each phase out of the recording (`scripts/pcap_slice.py`, by interface and time span),
finds the lab bridge that feeds each gateway interface from the interface's MAC address,
and runs `tcpreplay` on that bridge with the recorded timing. Stage 2's DDoS verdict and
block lines for the span are then judged by `scripts/replay_compare.py`: a phase passes when
its verdict count is within `REPLAY_TOLERANCE` (default 0.35, floor `REPLAY_FLOOR` of 5) of
the recorded count, a block happened wherever the recorded run blocked and no block
happened where it did not. A phase fails when `tcpreplay` exits with an error or the
recording is damaged (`pcap_slice.py` exits 3), and a failed warm-up replay stops the run.
Only counts are compared. The time of each verdict is not.

Only the gateway has to run. The sensor must use the capture mode of the recording and
hold a warmed baseline (`REPLAY_WARMUP=1` replays the recorded warm-up phase first, about 18
minutes). The replay checks detection and enforcement. Latency, probe loss, the limit ladder
and the client view need live clients and stay with the benchmark. A replayed attack phase
leaves blocks on the gateway, which `firewall_cli.py flush` clears. The tolerance is a
starting point, because the sensor learns its own baseline during a replay and the counts
do not repeat exactly.

## PDF report

When a session finishes, `benchmark_live.sh` writes `benchmark_report.pdf` into the
session folder, and `benchmark_repeat_sessions.sh` writes one into its `compare_<time>`
folder after the `END` line. A failure to render (for example WeasyPrint missing) logs a
warning and never fails the benchmark. Set `BENCHMARK_REPORT_PYTHON` to run the generator
with another interpreter, such as the Stage 2 virtual environment, which already has
WeasyPrint.

The report is a portrait A4 PDF in the look of the incident report on a light theme. It
holds a plain summary, the backends and settings (versions, floors, key run settings),
pass or fail checks, the detection and per phase tables, the cost of running, diagrams
with a short caption each, the gateway limit ladder and the client view when they were
recorded, and for repeated sessions the spread across sessions. A section with no data
shows "Not recorded in this run" and the rest renders. The footer states that all results
come from a simulated lab environment and that single runs are not proven figures.

The checks use starting points, not proven values, that can be changed with options:

| Check | Default limit | Option |
|-|-|-|
| Flood attack windows given a DDoS verdict | at least 90% | `--min-recall` |
| Disguised attack windows given a DDoS verdict (low and slow, concentrated low rate, fingerprint chaos, slowloris) | listed, no limit until V17 | none |
| Benign windows given a DDoS verdict | at most 5% | `--max-false-alarm` |
| Packets dropped by the network card | at most 0.1% of interface packets | `--max-nic-drop` |
| Interface packets seen by the sensor | at least 99% | `--min-capture-share` |
| Probe packets lost through the gateway | at most 1% | `--max-probe-loss` |
| Time from attack start to the first block | at most 60s | `--max-first-block-secs` |

Make or remake a report for an existing run with
`python3 scripts/make_benchmark_report.py benchmark-live-results/session_<time>`, or with
the Lab Control playbook "PDF report of a benchmark". Lab Control shows a "Report (PDF)"
button on the Results page when the run's files include `benchmark_report.pdf`.

### Backfill for earlier benchmarks

`python3 scripts/make_benchmark_report.py --backfill` writes one PDF per past benchmark
(never a combined one) from `benchmark-live-results`, the saved figures in `docs/data`
(`live_model_*.json`, `benchmark_*.json`) and the Lab Control runs of the benchmark
playbooks. A session whose `results.json` was never written is analysed from its own
logs, and older sessions that lack files show the missing sections as not recorded.
`--date YYYY-MM-DD` limits it to one day and can be given more than once. Both report
playbooks in Lab Control list the dates that have benchmarks as tick boxes (with
Select all and Clear), so several days can be reported in one run. Leaving every box
unticked covers every date (for the single report playbook, the newest benchmark).
The dates are listed newest first. `--list-dates` prints them as JSON.

`--out` names the folder the PDFs go to. It may be inside the repository, the temporary
directory or the Downloads folder (`~/Downloads`, or the folder named by
`FLOD_REPORT_EXPORT_DIR`), and a leading `~` is expanded. With `--out`, every PDF is
written there. Without it, a PDF goes beside the benchmark's own data when that folder
is git-ignored. Lab Control accepts the same Downloads folder for its path parameters,
or the folder named by `LABCTL_EXPORT_DIR`.
Lock files, logs and other loose files are skipped and listed. The PDF goes next to the
benchmark's data when that folder is inside the repository and ignored by git, otherwise
into `--out` (default `reports/benchmark-backfill`, named `YYYYMMDD-HHMMSS-<id>.pdf`).
Existing PDFs are kept unless `--force` is given. The run prints a validation table and
saves it as `backfill_summary.md`: benchmark, date, input files found, sections rendered
and degraded, PDF size and result. The exit code is 1 when a benchmark failed to render
at all. The Lab Control playbook is "PDF reports of all past benchmarks".

## Reading the results

- Figures are per phase, averaged over runs of the same backend.
- Each backend learns its own baseline, so the phases are comparable and the
  runs stay independent, but the generators do not repeat exactly. A difference
  of a few percent between two runs of one backend is normal, which is what
  `RUNS_PER_MODE` above 1 measures.
- Attack phases after the first inherit blocks from the earlier ones within a
  run, so their time to first block reads shorter than a cold start.
- Time to first detection includes the generator's ramp up after the phase
  begins, and the same ramp applies to both backends.
- The Per interface readings section lists each ingress interface's median rate
  and share for every phase, so a run with `EXTRA_INGRESS_IFACES` shows which
  traffic entered on which interface. The shares are medians over the readings
  in the phase and need not add to exactly 100 when readings are sparse.
- The interface counter covers all traffic on the interface, and the capture
  backend sees the filtered set, so the two throughput figures differ by design.
- Downtime measures the sensor restart. Traffic that arrives while the sensor
  is stopped goes unobserved. The full comparison of this window matters most
  for V17, where a fallback from a failed in-kernel program to the user space
  Random Forest is planned (see the [roadmap](roadmap.md)).

## Results

Sessions are listed newest first. The most recent run is the current
benchmark for recency purposes even when it tests a narrower question than
an older session did; a run that returns real figures is read for whatever
it shows, not skipped because its own write-up was scoped elsewhere.

### 31 Dec 2026, validation run with every firewall at once

The kernel run (`session_20261231T100150Z`, 10:02 to 12:02 UTC) and the libpcap run
(`session_20261231T192627Z`, 19:26 to 21:16 UTC) used the same 46 phase set, the same source
and target files and the v14 models, in the simulated lab environment, with
`FIREWALL_SELECTION=all` (nftables, iptables-nft, ipset, firewalld and XDP enforcing together),
the latency probe on `10.0.0.20` and packet recording on. The kernel run measured its own floors
(rate 4.6, entropy 0.3964). The libpcap run used fixed floors (rate 4.5, entropy 0.1144, ceiling
0.3431) from a libpcap calibration earlier the same day, so the two backends did not share floors.
One run per backend, merged into one report (`kernel_and_libpcap`).

| Window level figure | Kernel | libpcap |
|-|-|-|
| Attack windows given a DDoS verdict | 73.8% | 72.1% |
| Benign windows given a DDoS verdict | 0.3% | 1.2% |
| Precision | 99.8% | 99.6% |
| Accuracy | 80.8% | 77.5% |
| Windows | 26,545 | 27,894 |

12 checks, 4 failed (scored with the network card drop limit of 0.1% of interface packets):

| Check | Limit | Kernel | libpcap |
|-|-|-|-|
| Flood attack windows given a DDoS verdict | at least 90% | FAIL 84.1% | FAIL 78.6% |
| Disguised attack windows (listed) | no limit until V17 | 1.0% | 4.4% |
| Benign windows given a DDoS verdict | at most 5% | PASS 0.3% | PASS 1.2% |
| Packets dropped by the network card | at most 0.1% | PASS 0.002% (1,386 packets) | PASS 0.000% (0 packets) |
| Interface packets seen by the sensor | at least 99% | PASS 99.3% | PASS 99.3% |
| Probe packets lost through the gateway | at most 1% | FAIL 89.7% (worst phase) | FAIL 85.0% (worst phase) |
| Time from attack start to the first block | at most 60 s | PASS 11.7 s | PASS 10.4 s |

The cells that read `n/a` in earlier reports now carry figures: the firewall drop columns (the
nftables and XDP counters), the probe loss and round trip figures, the interface packets seen and
the firewall backends in use (`nftables, iptables-nft, ipset, firewalld, xdp`). The 51 million
packet figure of the previous session no longer appears, because the XDP program's deliberate
drops are subtracted from the card's drop counter.

The probe loss comes from the forged source flood phases: `attacker_rand_spoof_fixed` (89.7% on
kernel, 85.0% on libpcap) and `attacker_rand_spoof_varied` (65.4% kernel, 28.6% libpcap). The fixed
source forged flood alone drew a DDoS verdict on 0.0% of its windows on both backends (with Normal traffic
added: 91.4% kernel, 29.0% libpcap), and no phase of the forged floods placed a block, so the flood
saturated the path unopposed. The flood recall shortfall
comes from the same phases plus the fixed port, concentrated flood and pulse phases. All of these are
tracked under V16 in the roadmap. The 1,386 packets the network card dropped on the kernel backend are 0.002% of the interface packets, all of them in phases with attack traffic, and pass the 0.1% limit.

The checks were reviewed against the saved data of this run. The report now has a "Check details" section with the same figures:

- Flood recall: a phase counts as the larger of the received windows and the flagged windows. For libpcap that rule gives 78.6% where counting only received windows gives 85.5%, because the sensor flagged more windows than Stage 2 received in 11 libpcap phases (2 on kernel). On kernel the two figures are 84.1% in both cases. The phases below 90% are the fixed source forged flood (0.0% on both backends), the pulse phases (the windows in the quiet gaps count as attack windows), the fixed port phases (47% kernel, 2% libpcap) and the concentrated flood phases (35% to 45% kernel, 45% to 76% libpcap). Without those four types the flood recall is 95.5% on kernel and 99.0% on libpcap.
- The two backends were calibrated to different floors (entropy 0.3964 on kernel, 0.1144 on libpcap), so the gaps between their columns reflect the floors as well as the backends.
- Probe loss: every phase above the 1% limit is a forged source flood with no block placed. In those phases the probes that came back took 680 to 840 ms instead of 1 to 13 ms, and fewer packets left the gateway than entered it (for example 2,541 out against 19,523 in). The flood phases that placed blocks lost at most 1.1% of probes. The attacker only phases send fewer than 100 probes, so one probe is worth more than 1%.
- Limits, benign windows (5%), first block (60 s) and interface packets seen (99%) hold up against the data.

Earlier in the same day, with the 2.9.0 code and the v14 models, an earlier pair of runs
(`session_20261231T045149Z`) scored flood attack windows 86.5% (kernel) and 86.1% (libpcap).

### 31 Dec 2026, 2.9.0 with the v14 models and packet recording

`session_20261231T045149Z` ran the kernel backend (04:52 to about 07:05 UTC) and then
libpcap (about 07:05 to 09:11 UTC), one run each, in the simulated lab environment, on the
same two ingress and two egress interface topology and the same 46 phase set as 29 Dec. It is
the first session on the v14 models (retrained portable feature set) and the first with
packet recording (`RECORD_PCAP=1`). Results are from
`benchmark-live-results/session_20261231T045149Z/report.txt` and the PDF report written
beside it.

| Window level figure | Kernel | libpcap |
|-|-|-|
| Recall | 76.6% | 79.5% |
| Precision | 99.7% | 99.9% |
| False positive rate | 0.7% | 0.4% |
| Accuracy | 82.7% | 83.5% |
| Windows scored | 23,991 | 28,354 |

Against 29 Dec the false positive rate fell from 13.8% to 0.7% (kernel) and from 2.5% to
0.4% (libpcap). Recall is lower because every window of an attack phase counts as an attack
window and the attack set holds types that look like ordinary traffic.

**Report checks.** Across all attack windows the recall was 76.6% (kernel) and 79.5% (libpcap).
The report now splits the check: the four disguised attack types (low and slow, concentrated
low rate, fingerprint chaos, slowloris) are listed on their own line without a limit until V17
and drew verdicts in 0.4% and 1.0% of their windows. The remaining flood attack windows reached
86.5% and 86.1% against the 90% limit, so that check fails on both backends. The shortfall sits in
four flood types: pulse (about 62% to 67%), concentrated flood (43% to 88%), fixed port (10% to 23%)
and the fixed source forged flood run on its own (0.0% kernel, 1.5% libpcap). The other flood
phases averaged 97.5% (kernel) and 98.0% (libpcap). Benign windows given a DDoS verdict (0.7% and 0.4%) and the time to
the first block (27.2 s kernel, 14.1 s libpcap, against 60 s) passed. The packets dropped by
the network card check failed on kernel with 51,694,942 packets. The driver counter
`rx_xdp_drops` (53.2 million on the gateway) matches that figure: the XDP program drops
blocked sources on purpose, and the check counted those drops. The sampler now records
`ingress_xdp_drops` and the analysis subtracts it, so later runs report only drops the
program did not make. The interface packets seen check had no figure because the parser did
not read the sensor's newer status lines (libpcap counters with `kernel_received`, a kernel
line that lists both interfaces). It reads them now, and rerunning the analysis on this
session gives 99.1% (kernel) and 99.2% (libpcap), both passing. The probe packets lost check
has no figure because this session had no `LATENCY_PROBE_TARGET`; it is set for later runs.

**TTL crowd.** The three TTL crowd repeats drew DDoS verdicts in 3.1%, 2.4% and 0.2% of
windows on kernel and 0.5%, 0.8% and 0.0% on libpcap, with no blocks. The 29 Dec run drew
them in about a quarter to a third of the kernel windows. The Flash Crowd alone drew 0.2%
(kernel) and 0.8% (libpcap), and every Normal profile, including the bursty and sparse ones,
drew 0.0%.

**Agreement.** The backends gave the same DDoS verdict in 43 of 46 phases and the same
enforcement action in 41 of 46. The expected outcome matched in 33 (kernel) and 36
(libpcap) phases for the verdict and in 32 and 33 for the action.

**Attack types.** The plain floods (mp_flood, pulse, protocol shift, fixed port, concentrated
flood) drew verdicts in 43% to 100% of windows on both backends. Forged source floods alone
drew 0.0% (kernel) and 1.5% (libpcap) for the fixed source variant and verdicts on most
windows for the other two, and the fixed variant with Normal traffic added drew 96.7% on
kernel and 49.6% on libpcap. Slowloris and concentrated low rate stayed quiet on both
backends, as on 29 Dec. The attacker phase had its first block after 4.9 s (kernel) and
2.9 s (libpcap).

**Packet recording.** Both ingress interfaces were recorded in both runs, rotated every five
minutes and compressed: 360 MB (kernel) and 1.3 GB (libpcap), each with a 71 row
`phase_manifest.tsv`. The size cap was not reached. Some files were compressed twice
(`.gz.gz`); the stop step now compresses only files that are still uncompressed.

**Measurement notes.** The wide surge crowd with Normal traffic overloaded the crowd host
(2 CPUs, 768 MB) on both backends: the host sat at full CPU, answered ping and refused SSH,
and the script waited about 12 minutes (kernel) and 3 minutes (libpcap) until the host was
reset. Both phases ran their 90 seconds of traffic with that load on the crowd host, so
their figures describe a degraded generator. Lightening the generator and rerunning those
two phases is on the roadmap. The PDF report was not written by the script because it ran a
Python without the PDF library; the script now uses the Stage 2 environment, and the report
was written afterwards from the saved results.

### 29 Dec 2026, 2.9.0 coverage sweep on both backends

`session_20261229T122909Z` ran the kernel backend (12:29 to 14:45 UTC) and then libpcap
(14:46 to 16:53 UTC), one run each, in the simulated lab environment, on the same two
ingress and two egress interface topology as 28 Dec. It is the first session with the
coverage sweep (`COVERAGE_SECS=90`): four Normal profiles, and three Flash Crowd types alone
and with Normal traffic added, plus twelve attack types in the attack sweep (eight more
than before). Detection ran on release 2.9.0 (the sensor code of 2.8.2). Results are from
`benchmark-live-results/session_20261229T122909Z/report.txt`.

| Window level figure | Kernel | libpcap |
|-|-|-|
| Recall | 77.7% | 88.5% |
| Precision | 90.6% | 99.3% |
| False positive rate | 13.8% | 2.5% |
| Accuracy | 80.9% | 90.3% |
| Windows scored | 29,197 | 28,360 |

These figures count every window of an attack phase as an attack window, and the attack
set now includes types that look like ordinary traffic (slowloris, concentrated low rate,
fingerprint chaos, low and slow), so recall is lower than on 28 Dec by construction and the
two sessions are not a like for like comparison.

**Open finding, TTL crowd on the kernel backend.** The kernel false positive rate comes from
the three TTL crowd repeats. They drew 425, 584 and 458 DDoS verdicts in 1,556, 1,562 and
1,550 windows (rate only anomalies in nearly every window, no blocks, 4 to 22 rate limits
per phase). libpcap drew 116, 1 and 1 verdicts in 303, 368 and 376 windows. No TTL crowd
phase drew a verdict on either backend on 28 Dec, so this needs tracing before the TTL
crowd result is called stable (logged in `docs/known-gaps.md`).

**Coverage sweep.** All four Normal profiles stayed quiet on both backends. Of the ten
coverage phases, kernel drew a DDoS verdict in 1 (the dense NAT crowd alone, 1 verdict with
1 rate limit) and libpcap in 2 (the same phase, and the plain NAT crowd with Normal traffic
added, 2 verdicts with 2 rate limits). The wide surge crowd stayed quiet on both.

**Standard phases.** Normal drew no verdict on either backend. The Flash Crowd alone drew 1
verdict on kernel and 9 on libpcap (1 block on libpcap, rate limits on both). The attacker
phase drew 1,588 verdicts on kernel and 2,147 on libpcap, with 595 and 597 blocks.

**Agreement.** The backends gave the same DDoS verdict in 44 of 46 phases and the same
enforcement action in 42 of 46. Each matched the expected outcome in 35 phases for the
verdict, and in 30 (kernel) and 32 (libpcap) for the action. libpcap took an action in
four phases where kernel stayed quiet (low and slow, fixed port and fingerprint chaos with
Normal traffic added, and the plain NAT crowd with Normal traffic).

**Attack types.** DDoS verdicts with the type running alone, kernel then libpcap:

| Type | Kernel | libpcap |
|-|-|-|
| mp_flood | 794 | 1,075 |
| rand_spoof_fixed | 392 | 1,038 |
| rand_spoof_varied | 598 | 1,052 |
| rand_spoof_mixed | 627 | 1,062 |
| low_slow | 26 | 16 |
| pulse | 290 | 304 |
| proto_shift | 660 | 671 |
| fixed_port | 116 | 120 |
| fp_chaos | 10 | 4 |
| conc_flood | 151 | 183 |
| conc_low | 0 | 0 |
| slowloris | 0 | 0 |

The forged source floods draw fewer verdicts on kernel than on libpcap, the same pattern
as 28 Dec. The two concentrated types stand out on entropy (mean 0.000 and 0.006 against
0.97 to 1.00 for the distributed floods). Slowloris and concentrated low rate alone draw no
verdict on either backend, because their rate stays inside ordinary traffic. The slowest
first block was 12.3 s (protocol shift, kernel).

**Interfaces.** The per interface figure shows the attack traffic above its own normal on
the attacker interface (`enp2s0`) in the attack phases (4 readings for pulse, 1 for most
others) and the crowd traffic on the crowd interface (`enp8s0`), 10 readings in the wide
surge crowd with Normal traffic on kernel.

**Calibration, switches and rollback.** Calibration took 969 s on kernel (rate floor 5.2,
entropy floor 0.3953) and 996 s on libpcap (rate floor 5.0, entropy floor 0.1140). Warm-up
took 150 s and 130 s. Capture attached 1.6 s (kernel) and 0.3 s (libpcap) after the
switch. The rollback restored the tuning file identically and the capture status line
returned after 6.3 s.

**Measurement notes.** Four coverage phases (the plain NAT crowd and the wide surge crowd,
each with Normal traffic, on both backends) were stretched to 6 to 14 minutes. The two
generators together overloaded the crowd host (load average above 400) and its SSH answered
late, so the stop that follows the phase took minutes and the stop time was counted inside
the phase. The report cuts those phases to their 100 second observation window, and the
coverage verdict counts did not change. 2.9.0 marks the gap before the stop. The first
start of the benchmark failed at its first step on a repeated interface name, and the
libpcap capture mode check reported a false failure; both are fixed in 2.9.0 (see the
changelog).

### 28 Dec 2026, V15 on two ingress and two egress interfaces

`session_20261228T130701Z` ran the kernel backend (13:07 to 14:25 UTC) and then
libpcap (14:27 to 15:29 UTC), one run each, in the simulated lab environment. It is
the first session with the V15 topology: the sensor captured on two ingress interfaces
(`enp2s0` for the attacker and `enp8s0` for the crowd) and two egress interfaces
(`enp3s0` to the first victim network and `enp9s0` to a second victim network with its
own host, `192.168.17.20`), with six protected targets. The sequence is the full
benchmark: the seven standard phases, the attack sweep with the three forged source
floods, three TTL crowd repeats and the path shift. Detection ran on the merged window
of both ingress interfaces. Detection results below are from the report in
`benchmark-live-results/session_20261228T130701Z/report.txt`; the window level figures
are indicative, because every window of an attack phase counts as an attack window.

| Window level figure | Kernel | libpcap |
|-|-|-|
| Recall | 92.6% | 93.6% |
| Precision | 99.8% | 99.8% |
| False positive rate | 0.43% | 0.71% |
| Accuracy | 94.4% | 94.6% |

The two backends gave the same DDoS verdict in 19 of 20 phases and the same enforcement
action in 17 of 20. No Normal or TTL crowd phase drew a verdict on either backend. Stage
2 and the sensor were restarted several times by the benchmark's own calibration and
mode switches, and the rollback restored the tuning file identically.

**Interfaces.** Attack traffic arrived on `enp2s0` alone (99 to 100% of the packets in
every attack phase, 20,000 to 78,000 pps), the crowd on `enp8s0`, and the two TTL crowd
and Normal plus Flash Crowd phases split about 27% and 73% between them. The merged
window read the sum, and egress left through `enp3s0` and `enp9s0` by destination. The
Interfaces page, the new interface history tables and the PDF report all filled during
the run: the database held about 970 system samples and 3,400 interface samples (one
every 10 seconds), and a report for the three hours built in 0.3 s and rendered in 3.5 s
to 4 pages.

**Flash Crowd.** The Flash Crowd alone drew 10 DDoS verdicts in 1,164 windows on the
kernel backend (0.9%) and 9 in 1,107 on libpcap, with 2 and 3 rate limits and no blocks.
The Normal plus Flash Crowd phase drew 7 verdicts on kernel with one rate limit, and 12
verdicts with 13 blocks on libpcap, so one backend blocked a source in a clean phase.
The path shift Normal plus Flash Crowd phase drew none on kernel and 1 verdict with a
rate limit on libpcap. Both backends flagged the Flash Crowd phase as an anomaly in
about 1,100 to 1,200 windows (Stage 1) and Stage 2 mostly declined to call it an attack.

**Forged source floods.** DDoS verdicts per window scored, with the single TTL flood
and Normal traffic added in the second row of each pair:

| Phase | Kernel | libpcap |
|-|-|-|
| Single TTL flood alone | 275 of 568 (48%) | 895 of 905 (99%) |
| Single TTL flood with Normal | 502 of 592 (85%) | 902 of 939 (96%) |
| TTL and window varied, alone | 510 of 572 (89%) | 868 of 887 (98%) |
| TTL and window varied, with Normal | 579 of 616 (94%) | 804 of 834 (96%) |
| Two attack tools, alone | 557 of 583 (96%) | 905 of 918 (99%) |
| Two attack tools, with Normal | 557 of 588 (95%) | 566 of 636 (89%) |

No forged flood was blocked in either backend, since no single source reaches the
per-source bar, and the actions were rate limits only. The single TTL flood alone on
the kernel backend is the low figure (48%), against 99.1% in the 27 Dec session. The
kernel calibration did not apply floors in this session (below), so this run's kernel
floors were the ones already in force. A clean rerun of the same flood on the kernel
backend, on a fresh baseline learned from Normal traffic
(`scripts/validate_single_ttl_spoof.sh`, 28 Dec 15:53 UTC), gave a DDoS verdict on 720
of 725 flagged windows (99.3%) with no verdict in the Normal only period. The 48%
did not reproduce, and its cause in the long session is not isolated.

**Calibration.** On libpcap calibration applied (830 s, rate floor 5.0, entropy floor
0.0963). On the kernel backend it failed after 1,816 s (exit 3): `10.0.0.3` spent 59% of
its sample flagged, so floors derived from it would be biased, and the second victim saw
no Normal traffic (the crowd's Normal generator did not list its host), so it had no
baseline of its own. The kernel run used the floors already in force. The generator now
lists the second victim (`traffic-gen/attacker/locust.py`): 40 seconds of Normal traffic
sent 937 packets out of the second egress interface, where none left before. The
calibration failure on `10.0.0.3` (59% of its sample flagged) came from a young
baseline: a baseline learned from 200 windows has a narrow boundary, so steady Normal
traffic flags often, and calibration refuses a sample like that. Rerun on the gateway
under Normal traffic to all six targets, three applies of the floors derived from each
pass's clean windows brought the flagged share of every host from 28% to 51% (and one
at 1%) to 24%, 8%, 27%, 6% and 41%, then to 9.8%, 0%, 9.7%, 0% and 8.6%, all under the
25% limit. `benchmark_live.sh` now does this itself in apply mode: after a first pass
that is flagged too often it applies the floors from the clean windows, measures
strictly, and applies again if a host is still over the limit, up to
`CALIBRATE_MAX_APPLIES` (3) applies.

**Resources.** The kernel sensor peaked at 14 MB resident memory against 543 MB for the
libpcap sensor. Stage 2 peaked at 343 MB (kernel) and 313 MB. The Stage 2 handoff p95
reached 1,487 ms in the unpaced attack phase on the kernel backend, against 44 ms for
Normal traffic.

**Loss figures.** Whole capture loss averaged 0.09% on the kernel backend, with one
10 second sample peaking at 6.25%, and read 0 on libpcap throughout. The kernel
run's per interface ingress loss on `enp2s0` averaged 0.39 during the flood phases,
which is wrong: the NIC's drop counter also counts the packets the XDP program drops on
purpose for blocked sources (57.5 million of the 57.5 million `rx_dropped` on the
gateway). The sensor now subtracts its own drop counter
(`scripts/validate_v15_counts.sh` check 8 covers it: 50% of the packets were NIC
drops and the reported loss was 0.002%). The detection results above are unaffected,
and the interface loss figures stored during the kernel run are not to be used.
`scripts/validate_v15_counts.sh` also shows both backends counting within 0.2% of the
NIC on every interface, and a small libpcap buffer reporting 2.1% loss against a 2.0%
real shortfall.

![Share of attack phase windows given a DDoS verdict](images/20261228/live-detection-rate.svg)
![Share of benign phase windows given a DDoS verdict](images/20261228/live-false-alarm-rate.svg)
![Share of windows flagged by the Isolation Forest](images/20261228/live-isolation-forest-flags.svg)
![Seconds to the first DDoS verdict](images/20261228/live-time-to-first-verdict.svg)
![Seconds to the first block](images/20261228/live-time-to-first-block.svg)
![Window level recall, precision, accuracy and error rates](images/20261228/live-summary.svg)

### 27 Dec 2026, single TTL forged flood after the spoof retrain

`session_20261227T151420Z` ran the kernel backend (15:14 to 16:00 UTC) and then
libpcap (16:01 to 16:47 UTC), one run each, in the simulated lab environment. It is
a trimmed session: the seven standard phases and the single TTL forged flood
(`rand_spoof_fixed`) alone and with Normal traffic, with per host calibration first.
The models were retrained that day on 133,147 rows, which add 12 forged source
sessions (6 with one TTL and window, 6 with a second attack tool). DDoS verdicts from
Stage 2, with the windows the sensor flagged in brackets, against the full 27 Dec
session below:

| Phase | Kernel before | Kernel now | libpcap before | libpcap now |
|-|-|-|-|-|
| Flood alone | 178 (530) | 562 (567) | 63 (900) | 660 (900) |
| Flood with Normal | 529 (545) | 551 (552) | 722 (902) | 883 (905) |

That is 99.1% and 99.8% on the kernel backend and 73.3% and 97.6% on libpcap, with no
Isolation Forest flags in any of the four phases. libpcap with the flood alone is the
lowest figure and the one to watch. The comparison has two limits: it is one run per
backend, and the earlier session did not use this trimmed sequence, so it does not
separate the effect of the retrain from the effect of the run. A clean test on a fresh
baseline (`scripts/validate_single_ttl_spoof.sh`) gave 99.3% (kernel) and 99.7%
(libpcap) with the new models and 99.4% and 100% with the previous ones, and the
previous models logged 5 DDoS verdicts during the Normal only period on libpcap where
the new ones logged none.

### 27 Dec 2026, V13 sketch source counting and the victim limit

`session_20261227T073259Z` ran the kernel backend (07:33 to 08:40 UTC) and then
libpcap (08:41 to 09:44 UTC), one run each, in the simulated lab environment, with
the V13 sensor (sketch source counting on both backends) and the victim limit and
source based block bar in Stage 2. The attack sweep added a third forged source
variant, `rand_spoof_mixed`, which runs two attack tools with different TTLs, TCP
windows and option orders at the same time.

DDoS verdicts from Stage 2, with the windows Stage 1 flagged in brackets, kernel and
libpcap:

| Phase | Kernel | libpcap |
|-|-|-|
| Forged source, one TTL and window | 178 (530) | 63 (900) |
| Forged source, one TTL and window, with Normal | 529 (545) | 722 (902) |
| Forged source, varied | 483 (570) | 782 (814) |
| Forged source, varied, with Normal | 551 (550) | 664 (904) |
| Forged source, two tools | 504 (509) | 803 (820) |
| Forged source, two tools, with Normal | 524 (520) | 660 (900) |
| TTL crowd, three repeats | 0, 1, 1 (0, 0, 0) | 0, 0, 1 (0, 0, 0) |
| Path shift, attacker | 812 (822) | 908 (916) |

The forged floods ran at 19,000 to 28,000 packets per second. The kernel backend
counted them with no map drain errors, entropy at 1.000 and no receive loss, so the
sketch kept the entropy signal where the 65,536 entry source table alone would have
filled. The TTL crowd repeats and the Flash Crowd path shift drew no attack verdicts
and no Isolation Forest flags on either backend. The single TTL variant was the weak
case in this session; the section above reruns it after a retrain.

The benchmark's firewall counters read only the two ipsets, so they showed 0 drops for
these floods; the victim limit rules were not counted. Stage 2 now logs the packets a
limit dropped when it releases it, and the analysis totals them per phase. A separate
live run on the gateway (`scripts/validate_victim_limit.sh`) measured them: limits
installed on all five hosts within 2 seconds of the flood, 982,134 packets dropped,
and at the busiest interval 13,198 packets forwarded from 172,732 received. A paced
attack run on the same gateway had 33 sources blocked, where the earlier bar drew no
blocks.

### 25 Dec 2026, rerun after the spoof retrain and the enforcement fixes

`session_20261225T071622Z` ran the kernel backend (07:16 to 08:19 UTC) and then
libpcap (08:20 to 09:16 UTC), one run each, in the simulated lab environment. The
gateway carried the models retrained that morning on the lab sets including spoof
sessions (RandomForest and second model on 117,527 rows, Isolation Forest on 88,400
benign rows) and the batched rate limit writes. The kernel pass ran on the existing
floors, because `calibrate.py --strict` refused the biased sample (two victims
flagged 26%); the libpcap pass calibrated normally.

| Window level figure | Kernel | libpcap |
|-|-|-|
| Recall | 87.2% | 86.6% |
| Precision | 99.8% | 99.8% |
| Accuracy | 90.3% | 88.9% |
| False positive rate | 0.42% | 0.68% |
| False negative rate | 12.8% | 13.4% |

The 24 Dec run scored 76.5 and 75.9% recall; the false negatives were the four spoof
phases then. Verdicts per window in the spoof phases, kernel and libpcap: fixed
source 67 of 512 and 140 of 898 (first phase), 261 of 546 and 317 of 899 (second);
varied source 428 of 565 and 830 of 900, 493 of 555 and 584 of 900. The 24 Dec run
drew 0, 0, 38 and 10. The retrained RandomForest calls the spoof flood DDoS because
it was trained on windows with a very high rate and no dominant source; the old one
called 83.4% of them Normal.

Stage 2 handoff latency in the spoof phases was 130 to 380 ms mean, against 10,285
and 55,026 ms on 24 Dec, because Tier 3 and Tier 4 now write one `ipset restore`
and one database transaction per window.

![Share of attack phase windows given a DDoS verdict](images/20261225/live-detection-rate.svg)

![Share of benign phase windows given a DDoS verdict](images/20261225/live-false-alarm-rate.svg)

![Share of windows flagged by the Isolation Forest](images/20261225/live-isolation-forest-flags.svg)

![Time from phase start to the first DDoS verdict](images/20261225/live-time-to-first-verdict.svg)

![Time from phase start to the first block](images/20261225/live-time-to-first-block.svg)

![Window level recall, precision, accuracy and error rates](images/20261225/live-summary.svg)

Model statistics of the models deployed for this run (each model's metadata file and
the leave one session out confusion matrices from the retrain, 117,527 rows after
sampling from a 129,317 row file):

| Model | Rows fitted | Held out accuracy | File size | Other |
|-|-|-|-|-|
| Random Forest | 117,527 | 91.3% (depth 10) | 9.32 MB | |
| Second model | 117,527 | 91.5% (7 leaf nodes) | 0.29 MB | |
| Isolation Forest | 88,400 (benign only) | none (unlabelled) | 1.30 MB | contamination 0.04, held out: 4.0% benign and 54.5% DDoS flagged (metadata); the promotion run reported 4.5% and 49.8% |

![Leave one session out accuracy](images/20261225/model-accuracy.svg)

![Recall by class](images/20261225/model-recall-by-class.svg)

![Random Forest confusion matrix](images/20261225/model-confusion-random-forest.svg)

![Second model confusion matrix](images/20261225/model-confusion-second-model.svg)

![Isolation Forest outlier rate](images/20261225/model-isolation-forest.svg)

![Random Forest class given to the spoof flood rows](images/20261225/model-spoof-verdicts.svg)

The Random Forest confuses Normal with Flash Crowd most (9.0% of Normal rows are
called Flash Crowd, 4.1% of Flash Crowd rows are called Normal); the second model does
the same at 8.1% and 5.5%. They call 94.6% and 95.8% of DDoS rows DDoS.

**Blocks.** The two multi-port flood phases and every spoof phase drew 0 blocks on
both backends in this run (the 24 Dec run drew 224 and 252 blocks in the multi-port
phases on the kernel backend). The Stage 2 per source block bar was 7,439 to 10,637
pps for all five victims from the first flood window. After more than 400 consecutive
flagged windows the Stage 1 baseline accepts the flood as normal, which lifted
`mean_r + 10 * sigma_r` above every source. Two fixes followed, both validated on the
kernel backend (one run each):

| Kernel run, DDoS verdicts / blocks | 07:16 run | 10:02 run (rise limit) | 11:16 run (hold while flagged) |
|-|-|-|-|
| attacker_mp_flood | 662 / 0 | 635 / 273 | 635 / 276 |
| normal_attacker_mp_flood | 655 / 0 | 641 / 312 | 630 / 315 |
| attacker_rand_spoof_fixed | 67 / 0 | 96 / 0 | 158 / 0 |
| attacker_rand_spoof_varied | 428 / 0 | 388 / 0 | 448 / 0 |
| pathshift_attacker | 815 / 280 | 822 / 0 | 818 / 0 |

The first fix limited how fast the bar may rise (1% per window), which let a long
attack creep the bar up. The second holds the bar while Stage 1 has the target flagged
(`block_bar_max_rise_ratio` 1.0) and lets it follow the learned bar when calm. The
calm rate now takes only windows Stage 1 had not flagged. Window level figures of the
11:16 run: recall 90.1%, precision 99.8%, accuracy 92.6%, false positive rate 0.48%,
false negative rate 9.9%. Spoof phases draw rate limits and no blocks because each
spoofed source sends about one packet, so no single source reaches a per source bar.
`pathshift_attacker` draws verdicts and rate limits (51) and about 2,000,000 firewall
drops, and no blocks: its sources send about 680 pps and the bar entering the phase is
about 2,100 pps, set by the calm rate that the TTL crowd phases raised. Both are in
[known gaps](known-gaps.md).

**Network path shift.** The stage applied `netem` to the crowd host and the attacker
host without help. Shaped attack: 815 verdicts and 280 blocks on the kernel backend
and 917 and 295 on libpcap; the shaped benign phase drew 2 and 1 verdicts and no
blocks.

### 24 Dec 2026, validation run: known gap fixes on both backends

`session_20261224T201449Z` ran the kernel backend (20:15 to 21:23 UTC) and then
libpcap (21:24 to 22:26 UTC), one run each, in the simulated lab environment. The
gateway carried the benign only Isolation Forest (contamination 0.04) and the
analysis and calibration fixes of the `untied-gaps` branch. The run added three
randomized source spoof phases, three TTL crowd repeats and a network path shift
stage. Floors from calibration were rate 5.5, entropy 0.0712, ratio 0.0846 (kernel).
No victim client probe ran, so only gateway host metrics exist.

DDoS verdicts / blocks per phase (Stage 2):

| Phase | Kernel | libpcap |
|-|-|-|
| `normal` | 1 / 0 | 0 / 0 |
| `flash_crowd` | 1 / 0 | 1 / 0 |
| `attacker` | 1262 / 616 | 1797 / 630 |
| `normal_flashcrowd` | 7 / 14 | 3 / 0 |
| `normal_attacker` | 1079 / 490 | 1499 / 525 |
| `flashcrowd_attacker` | 1063 / 525 | 1496 / 525 |
| `all_three` | 1270 / 595 | 1797 / 616 |
| `attacker_mp_flood` | 635 / 224 | 899 / 310 |
| `normal_attacker_mp_flood` | 635 / 252 | 900 / 315 |
| `attacker_rand_spoof_fixed` | 0 / 0 | 0 / 0 |
| `normal_attacker_rand_spoof_fixed` | 0 / 0 | 0 / 0 |
| `attacker_rand_spoof_varied` | 38 / 0 | 58 / 0 |
| `normal_attacker_rand_spoof_varied` | 10 / 0 | 147 / 0 |
| `ttlcrowd_1`, `_2`, `_3` | 2, 5, 3 / 0 | 2, 0, 3 / 0 |
| `pathshift_normal_flashcrowd` | 0 / 0 | 0 / 0 |
| `pathshift_attacker` | 828 / 315 | 921 / 315 |

What it shows:

- Every detected attack phase blocks on both backends, and verdicts match Stage 1
  flagged windows within 3 at the edges (the double count is gone).
- The 14 blocks in the kernel `normal_flashcrowd` phase fell in its first second and
  hit attacker aliases only. No benign source was blocked in either pass.
- The Isolation Forest flagged 0.0 to 0.6% of windows in benign phases.
- Randomized source spoofing with one TTL and window drew no verdict and no
  enforcement; the per worker variant drew rate limits only. This stays an open gap.
- The path shift stage shaped only the first host of its loop, so the attacker was
  shaped by hand. The loop is still to be fixed.
- Calibration applied floors for 10.0.0.3 although 41% of its sample was flagged.
  The benchmark now passes `--strict`.

Charts for this run (regenerate with `python3 scripts/make_benchmark_charts.py
docs/data/benchmark_20261224.json docs/images`). Blue is the kernel backend and
orange is libpcap. One run per backend, so none of them shows run to run spread.

![DDoS verdicts per attack phase](images/bench-verdicts.svg)
![Blocks per attack phase](images/bench-blocks.svg)
![Ingress packets per second](images/bench-perf-in-pps.svg)
![Firewall drops per second](images/bench-perf-fw-pps.svg)
![Stage 1 CPU](images/bench-perf-s1-cpu.svg)
![Stage 2 CPU](images/bench-perf-s2-cpu.svg)
![Whole gateway CPU](images/bench-perf-sys-cpu.svg)
![Stage 1 memory](images/bench-perf-s1-rss.svg)
![Stage 2 memory](images/bench-perf-s2-rss.svg)
![Stage 2 handoff latency, mean](images/bench-perf-handoff-mean.svg)
![Stage 2 handoff latency, 95th percentile](images/bench-perf-handoff-p95.svg)
![Inference time, mean](images/bench-perf-inf-mean.svg)
![Inference time, 95th percentile](images/bench-perf-inf-p95.svg)
![NIC receive drops](images/bench-perf-rx-drops.svg)

The models as they ran during the benchmark, from the per phase figures of the
session report (`scripts/parse_live_model_stats.py`). Rates are per window and
treat every window of an attack phase as an attack window and every other window
as benign, so they are indicative. In the randomized spoof phases Stage 2 scored
far fewer windows than Stage 1 flagged (84 and 3 against about 530 each), so the
larger count is the denominator there.

| Window level figure | Kernel | libpcap |
|-|-|-|
| Recall (DDoS verdicts in attack phases) | 76.5% | 75.9% |
| Precision | 99.7% | 99.9% |
| Accuracy | 82.6% | 80.4% |
| False positive rate (benign phases) | 0.6% | 0.3% |
| False negative rate (attack phases) | 23.5% | 24.1% |

The false negatives are the four randomized spoof phases: 2,055 of the 2,096
missed windows on the kernel backend and 2,999 of 3,011 on libpcap. Every other attack phase
gives a DDoS verdict to 96% or more of its windows.

![Share of attack phase windows given a DDoS verdict](images/live-detection-rate.svg)
![Share of benign phase windows given a DDoS verdict](images/live-false-alarm-rate.svg)
![Share of windows flagged by the Isolation Forest](images/live-isolation-forest-flags.svg)
![Time to the first DDoS verdict](images/live-time-to-first-verdict.svg)
![Time to the first block](images/live-time-to-first-block.svg)
![Recall, precision, accuracy and false positive rate](images/live-summary.svg)

Model statistics of the three deployed models during this run (from each model's
metadata file; the spoof rows were scored with the same models):

| Model | Rows fitted | Held out accuracy | File size | Other |
|-|-|-|-|-|
| Random Forest | 115,943 | 90.9% (depth 10) | 9.29 MB | |
| Second model | 115,943 | 91.9% (7 leaf nodes) | 0.28 MB | |
| Isolation Forest | 88,400 (benign only) | none (unlabelled) | 1.23 MB | contamination 0.04, held out: 4.0% benign and 57.1% DDoS flagged |

The Random Forest gave 83.4% of 1,572 randomized spoof flood rows the class Normal,
11.2% Flash Crowd and 5.4% DDoS, against 98.7% DDoS on ordinary DDoS rows from the
training file. The 25 Dec section above has the retrained models' figures.

The libpcap handoff latency has no value for `normal_attacker_rand_spoof_varied`:
no Stage 2 latency summary landed inside that phase's window.

### 24 Dec 2026: V12 loss correction, block bar ceiling and mixed-data models

Release 2.1.1 plus the V12 changes ran on the gateway with models retrained on
the 127,733 row set that adds Normal plus Flash Crowd sessions (RandomForest
depth 10, leave one session out accuracy 0.909, second model 0.919 on the
sampled sessions, Isolation Forest contamination 0.1). The sensor runs on `aya`
0.16 and the wire protocol is version 3. The kernel backend ran twice in
`session_20261224T151848Z`. The benchmark configuration on the host listed only
the kernel backend, so the libpcap backend ran afterward as a single run in
`session_20261224T171233Z`. All results come from the simulated lab environment.

DDoS verdicts and blocks per phase (Stage 2):

| Phase | Kernel 1 | Kernel 2 | libpcap 1 |
|-|-|-|-|
| `normal` | 0 / 0 | 4 / 0 | 0 / 0 |
| `flash_crowd` | 0 / 0 | 4 / 0 | 2 / 0 |
| `attacker` | 1223 / 587 | 1357 / 597 | 1856 / 627 |
| `normal_flashcrowd` | 5 / 0 | 3 / 0 | 4 / 0 |
| `normal_attacker` | 1096 / 492 | 1113 / 387 | 1580 / 520 |
| `flashcrowd_attacker` | 1037 / 493 | 1113 / 525 | 1495 / 508 |
| `all_three` | 1281 / 623 | 1340 / 629 | 1798 / 629 |
| `attacker_mp_flood` | 679 / 305 | 657 / 293 | 908 / 298 |
| `normal_attacker_mp_flood` | 671 / 294 | 665 / 293 | 906 / 315 |

Each cell is verdicts / blocks. Every attack phase blocked on both backends.
The three phases that blocked nothing on 23 Dec (`flashcrowd_attacker`,
`all_three`, `normal_attacker_mp_flood`) now block 293 to 629 addresses. The
Class-2 lines print the per-source block bar, which stayed at 1000 packets per
second in the mixed phases, so the bar no longer rises above the attackers'
rates as the learned baseline absorbs the attack.

`normal_flashcrowd` still drew 3 to 5 DDoS verdicts (rate limited, never
blocked), and in kernel run 2 the `normal` and `flash_crowd` phases drew 4 each.
The mixed-data retrain did not remove these (see [Known Gaps](known-gaps.md)).

Calibration failed in both kernel runs: V12 added a `loss=` field to the
per-window debug line and `scripts/calibrate.py` no longer matched it, so no
window was usable. The fix is in release 2.2.0, and the libpcap run's
calibration applied (829 seconds, 1,284 windows for 10.0.0.6). The 10.0.0.6
anomaly did not recur.

The live V12 validation (`scripts/validate_v12_loss.sh`) passed 8 of 8 on the
rerun: with the default map sizes the median window loss was 0.0 and none of 64
windows reached the 0.10 quarantine ratio; with `--max-sources 8` all 64 windows
read loss above 0.10 (maximum 0.935), none raised an entropy flag, the learned
mean rate did not move, and the corrected rate was 3.6 times the uncorrected
one; a 64 KiB libpcap buffer dropped 78 packets and the windows reported it. The
first run of that script had read one window at 0.109 on the default map sizes at
the end of a flood (the packet counters and the source histogram are read a
moment apart), and the check now allows a single such window.

### 23 Dec 2026: release 2.1.0, models retrained under scikit-learn 1.10

Release 2.1.0 ran on the gateway with the models retrained on the same 124,630
row set under scikit-learn 1.10 (RandomForest leave one session out accuracy
0.897, second model 0.907, Isolation Forest contamination 0.1). The saved models
from before the upgrade could not be loaded under 1.10, so Stage 2 had run on
its safety rules alone from the first redeploy of the day until the retrain; an
earlier attempt at this benchmark ran in that state and was stopped, and its
results are not used. Each backend ran twice in the simulated lab environment,
with calibration applied in every run (the 2.1.0 fix to the floor pattern means
the calibrated floors are now accepted). Kernel runs 1 and 2 and the first
libpcap run are in `session_20261223T165036Z`. A host reboot interrupted the
second libpcap run, which was rerun on its own in `session_20261223T194218Z`;
the table below counts it as libpcap run 2.

DDoS verdicts per phase (Stage 2):

| Phase | Kernel 1 | Kernel 2 | libpcap 1 | libpcap 2 |
|-|-|-|-|-|
| `normal` | 0 | 2 | 0 | 0 |
| `flash_crowd` | 2 | 0 | 6 | 0 |
| `attacker` | 53 | 43 | 62 | 66 |
| `normal_flashcrowd` | 2 | 4 | 2 | 2 |
| `normal_attacker` | 77 | 62 | 75 | 86 |
| `flashcrowd_attacker` | 0 | 0 | 0 | 0 |
| `all_three` | 0 | 0 | 0 | 0 |
| `attacker_mp_flood` | 87 | 73 | 131 | 45 |
| `normal_attacker_mp_flood` | 0 | 0 | 0 | 0 |

Blocks in `attacker` were 329, 385, 280 and 280, and the first block came 4.8 to
6.6 seconds after the phase began in all four runs (the first DDoS verdict came
within 0.3 seconds). Every other phase rate limited and blocked nothing, apart
from 3 blocks in `normal_attacker_mp_flood` in libpcap run 2. The first attack
phase now draws verdicts in every run, where the 22 Dec 2026 benchmark drew 0 in
run 2 of the kernel backend.

Three results stay open (see [Known Gaps](known-gaps.md)). `flashcrowd_attacker`,
`all_three` and `normal_attacker_mp_flood` counted 0 verdicts in all four runs
while 500 to 630 rate limit actions were taken and the firewall dropped more than
99 percent of the arriving packets. The count of 0 came from Stage 2 logging a
verdict line only while blocks were held back, which later releases no longer do;
why those phases blocked nothing is not established. `normal_flashcrowd` drew 2 to 4 DDoS verdicts in every run, where
the 22 Dec 2026 run drew 0. In `flash_crowd` alone, 2 and 6 verdicts appeared in
one run of each backend and 0 in the other.

The two backends matched on the quiet `normal` phase and differed under attack:
the interface carried 7 to 15 percent fewer packets per second in the libpcap
runs during the attack phases (71,418 against 64,429 in `attacker`). The cause is
not established; each backend also ran under its own calibrated floors (rate floor
10.2 and 5.5 packets per second, entropy floor 0.2093 and 0.1256, for the last run
of each backend). Stage 1 CPU was higher with libpcap in every phase, 44.5 percent
against 28.7 in `attacker`. In kernel run 1, Stage 2 inference took 22 to 29
milliseconds a window.

### 22 Dec 2026: models retrained with TTL diverse sessions

The gateway's models were retrained on a 124,630 row set that adds 12 sessions
of TTL diverse Normal and Flash Crowd traffic (RandomForest leave one session out
accuracy 0.915, second model 0.919, Isolation Forest contamination 0.1), then the
kernel backend ran twice (session `session_20261222T190459Z`, 19:05 to 20:34
UTC) with every Normal, Flash Crowd and attack variant, in the simulated lab
environment. DDoS verdicts per phase:

| Phase | Run 1 | Run 2 |
|-|-|-|
| `normal` | 0 | 0 |
| `flash_crowd` | 0 | 0 |
| `attacker` | 77 | 0 |
| `normal_flashcrowd` | 0 (`bursty` and `hot`) | 0 (`baseline_ttl` and `ttl`) |
| `normal_attacker` | 213 | 37 |
| `flashcrowd_attacker` | 13 | 4 |
| `all_three` | 15 | 0 |
| `attacker_mp_flood` | 85 | 30 |
| `normal_attacker_mp_flood` | 5 | 0 |

The `ttl` Flash Crowd with `baseline_ttl` Normal traffic in `normal_flashcrowd`
drew 0 verdicts and no anomaly flags, against 308 and 352 on both earlier model
sets. This is one phase in one run, and run 1 did not exercise the `ttl` variant
in that phase.

Run 2 used different variants from run 1 in most phases, and `ttl` Flash Crowd
traffic ran only in `normal_flashcrowd` there (`flashcrowd_attacker` and
`all_three` used `even`). Run 1 ran it in `flashcrowd_attacker` and `all_three`,
alongside the attack.

Two problems remain (see [Known Gaps](known-gaps.md)). No phase in either run
blocked an address (0 blocks, only rate limits). In run 2 the first attack phase
(`attacker`) flagged 12 anomaly windows, drew 0 DDoS verdicts and dropped no
packets, so that attack went unanswered. `all_three` and
`normal_attacker_mp_flood` also drew 0 verdicts (43 and 4 anomaly windows), but
the firewall dropped 13.7 and 6.9 million packets in them, from rate limits that
earlier phases left in place.

### 20 Dec 2026, follow-up: two runs on each model set

The 20 Dec session showed no blocks in the multi port flood after the retrain.
To test whether the retrained models cause that, the kernel backend ran twice
on each model set with the multi port flood as the only attack variant and the
same calibration, traffic and timing: the retrained models (session
`session_20261220T152021Z`) and the gateway's earlier 15 Dec models, swapped in
from their `.prev` files (session `session_20261220T165517Z`). Both sessions
ended with exit 0 and a clean rollback. DDoS verdicts / blocks per phase:

| Phase | Retrained, run 1 | Retrained, run 2 | Earlier, run 1 | Earlier, run 2 |
|-|-|-|-|-|
| `attacker` | 44 / 385 | 17 / 36 | 50 / 371 | 38 / 350 |
| `attacker_mp_flood` | 55 / 0 | 59 / 13 | 22 / 0 | 75 / 0 |
| `normal_attacker_mp_flood` | 0 / 0 | 0 / 182 | 0 / 1 | 0 / 0 |
| `normal_flashcrowd` | 19 / 0 | 308 / 2 | 2 / 0 | 352 / 0 |

Two readings follow from these runs.

The missing blocks do not come from the retrained models. Blocking varies
between identical runs: the retrained models blocked 13 and 182 times in run 2
after blocking nothing in run 1, and the earlier models blocked almost nothing
in the multi port flood phases, as the retrained models did in their first run.
Both model sets blocked heavily in the first attack phase (`attacker`) of a
run. Block counts in a single run are not a measure of a model set in this lab
setup.

The `normal_flashcrowd` phase of the second run gave hundreds of DDoS verdicts
on both model sets (308 and 352), against 2 to 19 in the first run. The second
run's phase uses the Flash Crowd variant with per-source TTL diversity (`ttl`)
and Normal traffic with TTL diversity (`baseline_ttl`), the first run's uses the
`hot` variant. Both model sets call that traffic an attack, so this is a false
positive that the retrain did not introduce. The cause is not yet established
(see [Known Gaps](known-gaps.md)).

### 20 Dec 2026: release 1.13.0 with retrained models

Session `session_20261220T104036Z`, kernel then libpcap backend, one run
each, with the same phases, generators and calibration as the 19 Dec session.
The difference is the models: the gateway's three models were retrained on the
lab training set (120,975 rows, 771 sessions) before this run, using the 1.13.0
capped evaluation at depth 10, 7 leaf nodes and contamination 0.1. The 19 Dec
session ran the gateway's earlier models, dated 15 Dec. Both runs finished
cleanly and the rollback restored `tuning.env` unchanged. There was no pcap
recording this time.

The retrain scored the RandomForest at 0.888 and the second model at 0.886 on
a 100 session sample. The RandomForest figure is under the 0.90 gate floor and
passed only through the sample margin added in 1.13.0.

Calibration:

| | kernel | pcap |
|-|-|-|
| Rate floor (pps) | 5.4 | 5.9 |
| Entropy floor | 0.0613 | 0.1157 |
| Mean rate per target (pps) | 23.9 | 28.3 |
| Calibration time (s) | 1,237 | 965 |

DDoS verdicts per phase, 19 Dec (earlier models) against 20 Dec (retrained),
kernel / pcap:

| Phase | 19 Dec | 20 Dec |
|-|-|-|
| `normal` | 0 / 0 | 0 / 0 |
| `flash_crowd` | 0 / 2 | 2 / 2 |
| `attacker` | 34 / 34 | 23 / 27 |
| `all_three` | 36 / 92 | 26 / 43 |
| `attacker_syn_flood` | 40 / 45 | 61 / 65 |
| `attacker_mp_flood` | 55 / 45 | 60 / 69 |
| `attacker_single_mp` | 120 / 472 | 631 / 593 |
| `attacker_overlap` | 139 / 352 | 234 / 225 |

Normal traffic still produced no DDoS verdicts on either backend. The
`flash_crowd` phase produced 2 verdicts on both backends, and
`normal_flashcrowd` produced 2 (kernel) and 1 (pcap). Those are false
positives in a clean phase.

Blocks changed in one place. In `attacker_mp_flood` the earlier models led to
223 blocks on the kernel run and 56 on the libpcap run (251 and 63 in
`normal_attacker_mp_flood`). The retrained models produced no blocks in either
phase on either backend, only rate limits (279 and 315 on the kernel run, 315
and 315 on the libpcap run). The SYN flood phases still blocked (263 kernel,
275 pcap in `attacker_syn_flood`). The follow-up section above checked this and
found that the retrained models do not explain it.

Stage 1 used less CPU under the kernel backend again: `normal` 0.2% against
1.2%, `all_three` 2.4% against 14.8%, `attacker_syn_flood` 40.2% against 45.5%
and `attacker_mp_flood` 27.9% against 51.2%. Time to first block in
`attacker_syn_flood` was 8.2 s on the kernel run and 10.3 s on the libpcap run.
Each backend has one run, so the differences between the sessions and between
the backends are not established beyond this lab setup, and flood rates differ
between runs because the generator does not repeat exactly.

### 19 Dec 2026: release 1.12.0 on the gateway, with pcap recording

This session ran the 1.12.0 code with the gateway's earlier models (dated 15
Dec, before the model registry existed), so it is not a post-retrain run. The
20 Dec session above is.

Session `session_20261219T210704Z`, kernel then libpcap backend, one run
each, on 1.12.0 freshly deployed to the gateway VM. Every phase ran for both
backends: the seven base phases, then the six attack variants (`mixed`,
`shapeb`, `syn_flood`, `mp_flood`, `single_mp`, `overlap`) each alone and
with Normal traffic added. Both runs finished without error and the
rollback restored the original configuration (`tuning.env` identical, both
services active, XDP attached, both ipsets present).

The gateway's ingress traffic was recorded for the whole session, 62.7
million packets with a 96 byte snaplen, and is published as per-phase files
(see `lab/README.md`).

Calibration under each run's Normal traffic recommended the same rate floor
and slightly different entropy floors:

| | kernel | pcap |
|-|-|-|
| Rate floor (pps) | 5.5 | 5.5 |
| Entropy floor | 0.0837 | 0.1169 |
| Mean rate per target (pps) | 24.0 | 28.5 |
| Calibration time (s) | 1,816 | 844 |
| Restart to apply floors (s) | 6.3 | 5.2 |

Clean traffic stayed quiet. In the Normal phase neither backend produced a
DDoS verdict or an enforcement action. In the Flash Crowd phase the kernel
run produced none, and the libpcap run produced 2 verdicts and 40 rate
limits, the designed precaution on a concentrated crowd.

The backends saw the same traffic. Interface throughput differed by less
than 1% in nine of the 19 phases. The five phases beyond 6% are Flash Crowd
and the `syn_flood` and `mp_flood` variants, where the generator itself does
not repeat exactly: `syn_flood` read 60,427 pps on the kernel run and 67,080
on the libpcap run, and `mp_flood` 71,633 and 58,439.

Stage 1 used less CPU under the kernel backend in each of these phases:

| Phase | kernel | pcap |
|-|-|-|
| `normal` | 0.2% | 1.2% |
| `all_three` | 2.6% | 14.8% |
| `attacker_syn_flood` | 31.2% | 41.2% |
| `attacker_mp_flood` | 27.2% | 44.2% |

Detection and enforcement in the attack phases (DDoS verdicts, then blocks
and rate limits):

| Phase | kernel | pcap |
|-|-|-|
| `attacker` | 34 verdicts, 75 blocks, 652 limits | 34 verdicts, 78 blocks, 599 limits |
| `all_three` | 36 verdicts, 168 blocks, 659 limits | 92 verdicts, 173 blocks, 985 limits |
| `attacker_syn_flood` | 40 verdicts, 278 blocks, 37 limits | 45 verdicts, 312 blocks, 3 limits |
| `attacker_mp_flood` | 55 verdicts, 223 blocks, 57 limits | 45 verdicts, 56 blocks, 262 limits |
| `attacker_overlap` | 139 verdicts, 0 blocks, 126 limits | 352 verdicts, 0 blocks, 296 limits |

The `overlap` variant, whose sources mimic Normal traffic, was handled by
rate limits and never by blocks on either backend. Attack phases after the
first inherit blocks from earlier ones, since a block lasts an hour, so the
`normal_attacker_syn_flood` and `normal_attacker_mp_flood` phases show no new
verdicts.

Time to first block was under two seconds on both backends in four of the
attack phases that reported one. Three differ between the backends and are
one run each, so they are not a measured difference: `attacker_syn_flood`
(16.0 s kernel, 4.9 s libpcap), `attacker_mp_flood` (7.0 s and 10.8 s) and
`attacker_single_mp` (0.4 s and 30.4 s). The detection consistency
percentage reads low in the flood phases and the DDoS verdict share exceeds
100% in the `overlap` phases; see [Known Gaps](known-gaps.md).

Three problems with the lab itself cost two aborted starts before this run:
the victim's listeners and the generators' source aliases were gone after the
lab VMs had been shut off, the victim's HTTP responder reset connections
because it never read the request (fixed in `lab/campaign/http_response.sh`),
and an interrupted run left samplers running on the gateway.

### 15 Dec 2026: does the gateway matter, and detection agreement

Session `session_20261215T182327Z`, three backends (`off`, kernel, pcap)
against the same seven standard phases, the victim's own resources capped
to this lab's attack volume (see "Unprotected control and victim metrics"
above for why). The `off` run is the unprotected control; kernel and pcap
ran the same phase sequence afterward.

**Does the gateway matter:**

| | Availability | Victim CPU | rx pps | Goodput |
|-|-|-|-|-|
| Unprotected | 0.0% | 93-96% | 30k-33k | 0 |
| kernel | 100% | 3.1-22.9% | 159-504 | 0.05-0.13 Mbps |
| pcap | 100% | 6.3-28.3% | 299-576 | 0.04-0.07 Mbps |

Ranges across all 3 attack phases (`attacker`, `normal_attacker`, `all_three`).

**Detection agreement, kernel vs. pcap, same 7 phases:**

| Phase | Expected | Kernel verdict | pcap verdict | Kernel action | pcap action |
|-|-|-|-|-|-|
| normal | clean | quiet | quiet | quiet | quiet |
| flash_crowd | clean | verdict | verdict | acted | acted |
| attacker | attack | verdict | verdict | acted | acted |
| normal_flashcrowd | clean | verdict | verdict | acted | acted |
| normal_attacker | attack | verdict | verdict | acted | acted |
| flashcrowd_attacker | attack | quiet | quiet | acted | acted |
| all_three | attack | quiet | quiet | acted | acted |

DDoS verdict: the backends agree on 7 of 7 phases; kernel and pcap each
match the expected outcome in 3 of 7. Enforcement action: the backends
agree on 7 of 7 phases; each matches the expected outcome in 5 of 7. Flash
Crowd still draws a verdict (rate limits only, no blocks, the same shape
the 19 Sep and 20 Sep sessions below describe), and the two combined-attack
phases (`flashcrowd_attacker`, `all_three`) stay quiet on verdict while
still enforcing via rate limit, the same hysteresis-gated pattern. This
run used the same phase set the 25 Sep session reached 17 of 17 verdict
agreement on (see `CHANGELOG.md`'s 1.8.0 entry and the Live Benchmark
artifact; that session's own write-up never landed in this doc). Read
this 15 Dec figure as the current benchmark for detection agreement too,
not just for the gateway-matters question this session was run to
answer.

Every number below comes from this same session's `report.txt` and
`victim_report.txt`, read in full rather than summarized to a few
headline figures; a run that returns real numbers is read for all of
them, not just the ones its own original write-up singled out.

#### Detection, per phase (kernel_run1 / pcap_run1)

| Phase | Anomaly windows (kernel / pcap) | FP rate (kernel / pcap) | Detection consistency (kernel / pcap) | Enforcement: blocks (kernel / pcap) | Enforcement: rate limits (kernel / pcap) | Escalation rate (kernel / pcap) |
|-|-|-|-|-|-|-|
| normal | 3 / 2 | 0.0% / 0.0% | 100.0% / 100.0% | 0 / 0 | 0 / 0 | n/a |
| flash_crowd | 1,041 / 998 | 0.2% / 0.4% | 100.0% / 91.7% | 0 / 0 | 48 / 108 | n/a |
| attacker | 1,200 / 1,792 | n/a | 5.6% / 5.6% | 420 / 301 | 140 / 283 | 3.3% / 3.5% |
| normal_flashcrowd | 16 / 16 | 18.8% / 12.5% | 93.3% / 100.0% | 0 / 0 | 23 / 16 | n/a |
| normal_attacker | 1,012 / 1,496 | n/a | 6.7% / 6.7% | 0 / 9 | 511 / 523 | 6.1% / 4.8% |
| flashcrowd_attacker | 982 / 1,496 | n/a | 0.0% / 0.0% | 0 / 4 | 450 / 443 | 0.0% / 0.0% |
| all_three | 1,196 / 1,809 | n/a | 0.0% / 0.0% | 0 / 6 | 510 / 526 | 0.0% / 0.0% |

"FP rate" (false-positive rate of anomaly-flagged windows) is only
reported for the clean phases; an attack phase has no false-positive
denominator. Detection consistency on a clean phase counts bins with no
DDoS verdict; on an attack phase it counts attack-verdict bins after the
first detection, so `flashcrowd_attacker`/`all_three` reading 0.0% means
the verdict counter stayed below threshold for the rest of the phase even
though enforcement (rate limiting) kept firing throughout, the same
hysteresis-gated shape the detection-agreement table above shows. Mean
entropy and mean dominant source share, and the rate-only/entropy-only/both
signal split per phase, are in the backend-comparison tables further down.

#### Time to first X (seconds, attack phases only)

| Phase | First anomaly flag (kernel / pcap) | First DDoS verdict (kernel / pcap) | First block (kernel / pcap) | First rate limit (kernel / pcap) |
|-|-|-|-|-|
| attacker | 0.1 / 0.1 | 0.0 / 0.3 | 4.7 / 5.0 | 0.0 / 0.0 |
| normal_attacker | 0.2 / 0.1 | 0.2 / 0.4 | n/a / 1.0 | 0.0 / 0.0 |

`flashcrowd_attacker` and `all_three` never draw a DDoS verdict on either
backend (see above), so they have no first-verdict or first-block time to
report; enforcement there is rate-limit-only from signal thresholds, not
gated on a verdict.

#### System health, per phase (kernel_run1 / pcap_run1)

| Phase | Stage 1 CPU% | Stage 1 RSS avg MB | Stage 1 ctxsw/s (involuntary) | Stage 2 CPU% | Stage 2 RSS avg MB | Stage 2 ctxsw/s (involuntary) | System CPU busy% | System CPU kernel% | System CPU softirq% | System ctxsw/s |
|-|-|-|-|-|-|-|-|-|-|-|
| normal | 0.2 / 0.6 | 7.2 / 271.0 | 4 (0) / 231 (6) | 5.0 / 5.1 | 373.8 / 368.7 | 27 (2) / 34 (7) | 2.2 / 2.6 | 0.7 / 1.0 | 0.1 / 0.2 | 345 / 762 |
| flash_crowd | 0.4 / 2.2 | 7.2 / 271.1 | 4 (0) / 1,106 (25) | 20.3 / 25.5 | 376.6 / 373.4 | 103 (8) / 102 (21) | 7.0 / 9.7 | 1.6 / 2.2 | 0.6 / 0.7 | 570 / 2,526 |
| attacker | 33.4 / 56.3 | 8.8 / 271.5 | 21 (18) / 17,999 (1,197) | 19.3 / 39.9 | 376.7 / 376.6 | 113 (15) / 155 (87) | 29.1 / 45.9 | 20.3 / 22.6 | 13.2 / 11.6 | 847 / 33,153 |
| normal_flashcrowd | 0.4 / 3.4 | 10.1 / 271.5 | 4 (0) / 1,492 (25) | 5.7 / 7.5 | 376.7 / 376.8 | 28 (2) / 45 (9) | 2.9 / 5.8 | 1.2 / 2.7 | 0.5 / 1.0 | 349 / 3,126 |
| normal_attacker | 32.1 / 52.1 | 10.1 / 271.5 | 18 (15) / 15,189 (988) | 19.8 / 40.8 | 376.8 / 376.8 | 109 (13) / 186 (113) | 29.7 / 47.2 | 21.0 / 22.2 | 14.2 / 11.8 | 718 / 28,003 |
| flashcrowd_attacker | 33.8 / 50.1 | 10.1 / 271.7 | 17 (14) / 13,514 (745) | 21.5 / 43.0 | 376.8 / 376.1 | 108 (13) / 185 (117) | 30.2 / 48.5 | 20.8 / 21.9 | 13.7 / 11.7 | 667 / 25,390 |
| all_three | 33.9 / 55.4 | 10.1 / 271.7 | 18 (15) / 17,278 (1,066) | 22.4 / 41.1 | 376.9 / 375.8 | 111 (13) / 169 (101) | 30.0 / 47.9 | 20.1 / 23.2 | 12.9 / 12.4 | 670 / 31,987 |

Stage 1's RSS gap (kernel single digit MB, pcap 271-272 MB throughout) and
context-switch gap (kernel single/double digit, pcap in the thousands
under attack) repeats the same backend-architecture difference the 19/20
Sep sessions below measured; this session reproduces it on the current
code and current attack volume.

#### Stage 2 latency, per phase (kernel_run1 / pcap_run1, ms)

| Phase | Handoff mean | Handoff p95 | Handoff max | Inference mean | Inference p95 | Inference max | Enforcement mean | Enforcement p95 | Enforcement max | window_to_rule mean | window_to_rule p95 | window_to_rule max |
|-|-|-|-|-|-|-|-|-|-|-|-|-|
| normal | 20.56 / 1.37 | 72.54 / 15.73 | 143.47 / 28.10 | 18.06 / 21.97 | 27.16 / 33.91 | 32.90 / 43.49 | n/a | n/a | n/a | n/a | n/a | n/a |
| flash_crowd | 21.33 / 50.46 | 71.09 / 913.40 | 143.93 / 1,788.59 | 20.81 / 28.52 | 31.25 / 70.10 | 38.12 / 118.40 | n/a / 3.27 | n/a / 87.39 | n/a / 87.39 | n/a / 57.91 | n/a / 158.85 | n/a / 158.85 |
| attacker | 24.55 / 28.21 | 78.55 / 397.41 | 332.63 / 1,009.31 | 23.18 / 38.69 | 38.97 / 64.87 | 122.05 / 147.76 | 0.25 / 0.28 | 2.92 / 3.00 | 25.96 / 149.32 | 58.52 / 115.88 | 211.57 / 782.84 | 410.89 / 1,070.92 |
| normal_flashcrowd | 18.87 / 5.26 | 88.26 / 39.49 | 891.00 / 103.32 | 18.20 / 34.94 | 37.03 / 53.21 | 50.52 / 68.73 | 0.25 / 0.24 | 2.16 / 2.89 | 11.60 / 7.56 | 87.07 / 45.06 | 230.60 / 79.94 | 908.22 / 144.38 |
| normal_attacker | 22.87 / 12.05 | 74.25 / 367.04 | 278.25 / 461.88 | 23.61 / 40.24 | 37.55 / 62.07 | 44.61 / 84.57 | 0.21 / 0.23 | 3.39 / 2.85 | 91.43 / 118.27 | 58.44 / 78.12 | 119.96 / 507.30 | 378.61 / 639.80 |
| flashcrowd_attacker | 24.92 / 10.02 | 76.60 / 64.68 | 199.94 / 500.78 | 25.00 / 42.87 | 37.60 / 66.98 | 49.82 / 137.72 | 0.30 / 0.27 | 3.14 / 2.86 | 81.53 / 26.93 | 56.98 / 58.12 | 116.82 / 123.99 | 388.63 / 681.46 |
| all_three | 26.29 / 13.59 | 76.08 / 62.24 | 273.58 / 361.43 | 26.00 / 40.04 | 37.88 / 55.77 | 68.47 / 109.77 | 0.33 / 0.28 | 3.34 / 3.07 | 155.33 / 189.57 | 60.23 / 59.05 | 116.39 / 120.01 | 319.58 / 418.24 |

#### Traffic and firewall drops, per phase (kernel_run1 / pcap_run1)

| Phase | Backend-seen pps | Ingress pps | Ingress Mbit/s | Egress pps | Egress Mbit/s | NIC rx drops | Firewall drops (pps) |
|-|-|-|-|-|-|-|-|
| normal | 51 / 50 | 55 / 53 | 0.1 / 0.1 | 52 / 51 | 0.1 / 0.1 | 58 / 0 | 0.0 / 0.0 |
| flash_crowd | 383 / 248 | 694 / 258 | 0.4 / 0.2 | 693 / 256 | 0.4 / 0.2 | 58 / 0 | 0.0 / 0.0 |
| attacker | 63,843 / 36,005 | 65,404 / 36,185 | 31.4 / 17.4 | 6 / 734 | 0.0 / 0.3 | 88 / 0 | 63,818.6 / 34,830.1 |
| normal_flashcrowd | 2,170 / 393 | 378 / 357 | 0.3 / 0.3 | 371 / 355 | 0.3 / 0.3 | 71 / 0 | 105.5 / 60.2 |
| normal_attacker | 64,421 / 33,793 | 65,481 / 34,216 | 31.5 / 16.5 | 631 / 346 | 0.3 / 0.2 | 72 / 0 | 65,029.6 / 33,791.9 |
| flashcrowd_attacker | 62,375 / 33,753 | 62,380 / 33,978 | 30.0 / 16.4 | 374 / 300 | 0.3 / 0.3 | 72 / 0 | 62,079.5 / 33,637.5 |
| all_three | 58,410 / 38,211 | 58,513 / 38,444 | 28.3 / 18.6 | 501 / 293 | 0.4 / 0.3 | 90 / 0 | 57,284.3 / 37,388.4 |

pcap's own capture layer reported 0 dropped packets (0 unparseable, 0
non-IP, 0 truncated, 0 read timeouts) in every phase; its interface-level
rx drops read 0 because the NIC counter that shows 58-90 for kernel is
read from a different point in the path for pcap's AF_PACKET socket, not
because pcap dropped nothing the kernel path also saw.

#### Calibration (apply), during warm-up

| Target | Kernel: clean windows / flagged% / mean pps / peak pps / rate floor / entropy floor | pcap: clean windows / flagged% / mean pps / peak pps / rate floor / entropy floor |
|-|-|-|
| 10.0.0.2 | 1,260 / 0.0% / 13.6 / 18.6 / 2.8 / 0.1759 | 1,142 / 0.0% / 8.6 / 12.4 / 2.0 / 0.2468 |
| 10.0.0.3 | 1,211 / 0.8% / 6.5 / 8.9 / 1.3 / 0.0581 | 1,009 / 3.8% / 3.9 / 5.1 / 1.0 / 0.0584 |
| 10.0.0.4 | 1,162 / 5.1% / 6.1 / 8.0 / 1.0 / 0.0532 | 1,167 / 0.0% / 10.6 / 13.8 / 1.8 / 0.0536 |
| 10.0.0.5 | 1,150 / 6.0% / 6.9 / 9.6 / 1.4 / 0.0636 | 1,151 / 0.0% / 10.1 / 13.1 / 1.7 / 0.0560 |
| 10.0.0.6 | 1,224 / 0.0% / 8.1 / 10.8 / 1.5 / 0.0565 | 1,155 / 0.0% / 9.8 / 12.3 / 1.5 / 0.0547 |
| 10.0.0.20 | 1,005 / 0.0% / 0.0 / 0.0 / 1.0 / 0.0010 | not calibrated this run |

Recommended for all targets: kernel `--rate-sigma-floor 2.8
--entropy-sigma-floor 0.1759 --entropy-sigma-ceiling 0.5278`, pcap
`--rate-sigma-floor 2.0 --entropy-sigma-floor 0.2468
--entropy-sigma-ceiling 0.7403`. Calibration took 1,236s (kernel) / 1,296s
(pcap); restart to apply the recommended floors took 6.2s (kernel) / 5.2s
(pcap), with the baseline back within ~10s on both. The rate floors
differ by -29% between backends, so each backend ran its phases under its
own thresholds, part of any detection-figure difference above.

#### Switching, warm-up and rollback

| Figure | Kernel | pcap |
|-|-|-|
| Sensor stop | 0.012s | 0.030s |
| Downtime until capture attached | 1.320s | 0.070s |
| Downtime until first capture status line | 6.341s | 8.548s |
| Warm-up to a working baseline | 190s (confirmed) | 210s (confirmed) |
| Post-checks (stage1/stage2 active, capture_mode, xdp_program, both ipsets) | all pass | all pass |

Rollback to the original configuration: `tuning.env` restored identical,
capture attached after 1.368s, first capture status line after 6.387s, 0
baselines restored from the live file (none needed), and all 6
post-rollback checks passed (stage1_active, stage2_active, capture_mode
kernel, xdp_program attached, both ipsets present).

#### Final firewall state and whole-run system health

| | kernel_run1 | pcap_run1 |
|-|-|-|
| Blocked (hard) | 30 | 32 |
| Rate-limited | 132 | 131 |
| Stage 1 peak RSS | 10.1 MB | 271.7 MB |
| Stage 2 peak RSS | 376.9 MB | 376.8 MB |
| Stage 1 restarts during the run | 3 (pids 162015, 167043, 188543) | 3 (pids 210999, 216503, 238777) |
| System-health samples over the run | 493 | 506 |

#### Backend comparison, kernel vs. pcap (Δ = pcap relative to kernel)

| Phase | Ingress pps Δ | Ingress Mbit/s Δ | Backend-seen pps Δ | Egress pps Δ | Egress Mbit/s Δ |
|-|-|-|-|-|-|
| normal | -3.8% | -7.4% | -2.6% | -0.4% | -1.9% |
| flash_crowd | -62.8% | -58.8% | -35.2% | -63.1% | -57.2% |
| attacker | -44.7% | -44.7% | -43.6% | +13177.4% | +9771.6% |
| normal_flashcrowd | -5.6% | -6.0% | -81.9% | -4.3% | -4.2% |
| normal_attacker | -47.7% | -47.7% | -47.5% | -45.2% | -39.0% |
| flashcrowd_attacker | -45.5% | -45.3% | -45.9% | -19.8% | -0.6% |
| all_three | -34.3% | -34.2% | -34.6% | -41.5% | -28.3% |

The egress-pps/Mbit/s swings for `attacker` (kernel's own egress is near
0, almost nothing routes back out during a pure flood phase on the kernel
backend's own counters) make the percentage delta look enormous; read the
raw kernel/pcap pair above instead of the percentage there.

| Phase | Stage 1 CPU Δ | Stage 2 CPU Δ | System CPU busy Δ | System softirq Δ | Stage 1 ctxsw/s Δ | Stage 2 ctxsw/s Δ | System ctxsw/s Δ |
|-|-|-|-|-|-|-|-|
| normal | +178.3% | +0.2% | +16.4% | +42.7% | +5649.3% | +24.8% | +121.0% |
| flash_crowd | +405.4% | +25.7% | +38.4% | +7.7% | +25673.3% | -0.5% | +342.9% |
| attacker | +68.7% | +107.3% | +57.8% | -12.3% | +86053.3% | +37.5% | +3815.9% |
| normal_flashcrowd | +790.1% | +32.2% | +100.8% | +102.5% | +36748.5% | +63.0% | +794.4% |
| normal_attacker | +62.2% | +105.6% | +58.6% | -16.3% | +83480.3% | +69.8% | +3802.8% |
| flashcrowd_attacker | +48.4% | +100.0% | +60.3% | -14.3% | +80178.3% | +71.2% | +3709.1% |
| all_three | +63.6% | +83.4% | +59.6% | -4.4% | +95918.7% | +52.4% | +4673.4% |

| Phase | Stage 1 RSS Δ | Stage 2 RSS Δ | Handoff latency Δ | Inference latency Δ | Enforcement latency Δ | window_to_rule Δ |
|-|-|-|-|-|-|-|
| normal | +3676.8% | -1.4% | -93.3% | +21.6% | n/a | n/a |
| flash_crowd | +3677.7% | -0.8% | +136.6% | +37.0% | n/a | n/a |
| attacker | +2992.0% | -0.0% | +14.9% | +66.9% | +12.2% | +98.0% |
| normal_flashcrowd | +2595.3% | +0.0% | -72.1% | +92.0% | -5.5% | -48.2% |
| normal_attacker | +2595.3% | +0.0% | -47.3% | +70.4% | +9.3% | +33.7% |
| flashcrowd_attacker | +2596.6% | -0.2% | -59.8% | +71.5% | -7.3% | +2.0% |
| all_three | +2596.7% | -0.3% | -48.3% | +54.0% | -15.8% | -2.0% |

| Phase | Entropy-involved anomaly windows Δ | Mean entropy Δ | Mean dominant source share Δ | DDoS verdict share of anomaly windows Δ |
|-|-|-|-|-|
| normal | n/a | -0.2% | -31.3% | n/a |
| flash_crowd | +160.8% | +1.4% | -11.5% | +108.6% |
| attacker | -77.7% | +1.0% | +13.5% | +5.5% |
| normal_flashcrowd | -100.0% | +2.9% | -14.8% | -33.3% |
| normal_attacker | -88.6% | +4.7% | +27.1% | -21.4% |
| flashcrowd_attacker | -3.9% | +3.8% | +28.7% | n/a |
| all_three | +0.0% | +6.6% | +20.6% | n/a |

Time-to-first-X deltas: first anomaly flag -31.5% (`attacker`), -63.3%
(`normal_attacker`); first DDoS verdict +1419.8% (`attacker`, 0.0s to
0.3s, a small absolute gap reading as a large percentage), +60.6%
(`normal_attacker`); first block +7.3% (`attacker`); `normal_attacker`'s
first-block has no kernel-side figure (`n/a`) since that phase's first
block on kernel was inherited from an earlier phase's still-active block,
not a fresh one.

#### Client view, per phase (unprotected / kernel / pcap)

Plain page `http://10.0.0.2:51223/` and the 1 MB `bench.bin` download,
requested by the client host through the lab. "ok%" is successful
requests; "timeout%"/"refused%" are the failure modes that distinguish
"the gateway dropped this" (timeout) from "nothing is listening"
(refused, not seen in this session).

| Phase | req/s (plain, U/K/P) | ok% (plain, U/K/P) | p95 ms (plain, U/K/P) | ok% (bench.bin, U/K/P) | p95 ms (bench.bin, U/K/P) | Goodput Mbps (bench.bin, U/K/P) |
|-|-|-|-|-|-|-|
| normal | 0.1/0.1/0.1 | 100.0/100.0/100.0 | 2.5/1.8/1.9 | 100.0/100.0/100.0 | 19,219/18,986/18,714 | 0.9/0.9/0.9 |
| flash_crowd | 0.0/0.0/0.0 | 100.0/100.0/100.0 | 148.3/12.8/4.2 | 0.0/80.0/100.0 | n/a/27,013/27,669 | n/a/0.7/0.8 |
| attacker | 0.0/0.1/0.1 | 0.0/100.0/100.0 | n/a/2.7/10.7 | 0.0/100.0/100.0 | n/a/17,982/18,309 | n/a/1.0/1.0 |
| normal_flashcrowd | 0.0/0.0/0.0 | 100.0/100.0/100.0 | 176.0/131.4/781.2 | 0.0/66.7/83.3 | n/a/22,643/22,510 | n/a/0.8/0.8 |
| normal_attacker | 0.0/0.0/0.0 | 0.0/100.0/100.0 | n/a/5.1/5.0 | 0.0/100.0/100.0 | n/a/25,663/23,014 | n/a/0.7/0.8 |
| flashcrowd_attacker | 0.0/0.0/0.0 | 0.0/100.0/100.0 | n/a/327.0/6.0 | 0.0/80.0/100.0 | n/a/26,316/29,434 | n/a/0.7/0.6 |
| all_three | 0.0/0.0/0.0 | 0.0/100.0/100.0 | n/a/213.3/11.0 | 0.0/40.0/100.0 | n/a/27,196/27,428 | n/a/0.6/0.7 |

Unprotected's plain-page ok% drops to 0.0% in every attack phase (100%
timeout, not refused); the 1 MB download fares the same. Protected
(kernel or pcap), the plain page never drops below 100% ok, and the
worst p95 latency on either protected backend across all phases is pcap's
781.2ms in `normal_flashcrowd`, against unprotected's own 176.0ms in the
same phase (a non-attack phase for both, so this gap is itself the
backend/process overhead difference, not an attack effect).

#### Host CPU and interface throughput, per phase (unprotected / kernel / pcap)

Gateway, victim, attacker and crowd hosts, CPU busy avg/max % and each
host's primary interface rx/tx Mbps and pps. One row per phase; `U`/`K`/`P`
are unprotected/kernel/pcap.

| Phase | Gateway CPU avg/max (U/K/P) | Victim CPU avg/max (U/K/P) | Attacker-host CPU avg/max (U/K/P) | Crowd-host CPU avg/max (U/K/P) |
|-|-|-|-|-|
| normal | 0.8/5.0, 2.2/5.4, 2.6/5.7 | 1.9/4.9, 1.8/3.9, 2.0/4.9 | 0.3/1.0, 0.3/1.5, 0.4/1.5 | 2.9/31.8, 2.8/32.0, 3.0/24.6 |
| flash_crowd | 2.0/4.2, 7.0/40.6, 9.7/32.1 | 20.0/53.7, 9.1/51.2, 9.3/26.6 | 0.6/21.7, 0.5/15.3, 0.5/2.9 | 45.4/69.0, 18.6/33.7, 15.8/40.4 |
| attacker | 27.8/33.7, 29.3/41.4, 45.5/72.8 | 93.4/99.4, 3.1/88.9, 6.3/92.1 | 99.9/100.0, 99.4/100.0, 99.2/100.0 | 1.4/64.7, 1.4/72.1, 2.2/19.8 |
| normal_flashcrowd | 2.7/23.2, 2.9/6.9, 6.0/38.7 | 27.0/58.0, 8.3/45.8, 12.0/31.5 | 0.9/55.7, 0.4/2.0, 1.0/63.1 | 57.3/81.4, 16.8/37.5, 22.5/58.0 |
| normal_attacker | 27.0/33.2, 29.7/34.9, 47.1/58.5 | 96.0/99.5, 16.0/82.1, 21.5/86.9 | 100.0/100.0, 100.0/100.0, 100.0/100.0 | 1.5/34.3, 5.5/24.4, 11.1/39.2 |
| flashcrowd_attacker | 27.3/35.0, 30.3/39.8, 48.4/66.9 | 96.4/100.0, 18.4/39.1, 28.3/39.0 | 100.0/100.0, 100.0/100.0, 100.0/100.0 | 5.3/53.4, 11.2/31.0, 25.9/40.9 |
| all_three | 27.1/33.2, 30.1/38.4, 47.8/61.7 | 95.4/99.5, 22.9/44.0, 25.6/43.4 | 99.0/100.0, 98.7/100.0, 99.0/100.0 | 5.5/12.3, 19.4/35.9, 29.1/49.8 |

| Phase | Victim rx Mbps peak (U/K/P) | Victim rx pps (U/K/P) |
|-|-|-|
| normal | 0.13/0.15/0.10 | 51/53/51 |
| flash_crowd | 7.57/11.78/0.30 | 937/594/258 |
| attacker | 17.59/12.64/14.86 | 30,542/159/576 |
| normal_flashcrowd | 8.26/4.00/0.57 | 1,010/425/352 |
| normal_attacker | 17.67/4.39/2.22 | 33,473/494/317 |
| flashcrowd_attacker | 17.73/0.43/0.40 | 31,934/375/301 |
| all_three | 17.82/0.56/0.57 | 32,122/504/299 |

The victim's own rx pps collapses from the tens of thousands (unprotected)
to the hundreds (kernel or pcap) in every attack phase, the same shape the
gateway-matters headline table above already showed at the per-run-average
level; this table is the same thing per phase, confirming it holds
throughout rather than only on average.

#### Verdict (from the benchmark harness's own threshold check)

Thresholds for "degraded": availability drop >= 5.0 points, p95 latency
>= 2.0x the run's own Normal phase, victim CPU busy >= 80.0%, or listen
queue drops (starting points, not proven values).

| Phase | Result |
|-|-|
| attacker | unprotected victim DEGRADED: availability fell 100.0 points (100.0% to 0.0%); victim CPU busy 93% |
| normal_attacker | unprotected victim DEGRADED: availability fell 100.0 points (100.0% to 0.0%); victim CPU busy 96% |
| flashcrowd_attacker | unprotected victim DEGRADED: availability fell 100.0 points (100.0% to 0.0%); victim CPU busy 96% |

`all_three` carries the same attack traffic as the other two attack
phases and is not separately re-checked by the harness's verdict pass
(it checks the three phases explicitly named above); its own client-view
and host-CPU rows in the tables above show the identical unprotected
collapse (0% ok, 95.4-99.5% victim CPU), so the omission is the harness's
own scope, not a result that differs.

### Two 19 Sep sessions

The second session (`session_20260919T141144Z`, 14:11 to 16:14 UTC) is the one
to rely on. Forwarding to the targets worked throughout (no NetworkManager event
on the egress interface, and no phase with incoming traffic and no egress), the
`mp_flood` generator sent traffic, and the two backends calibrated to nearly the
same floors (rate 2.3 and 2.2, entropy 0.0780 and 0.0787). The first session
(`session_20260919T103029Z`, 10:30 to 12:30 UTC) ran its kernel half with the
egress interface down for most of the first 30 minutes, so its warm-up,
calibration, `normal` and `flash_crowd` phases are not comparable, and its
`mp_flood` phases carry no data (see the problems below).

### Capture and resource use (second session)

| Figure | Kernel | libpcap |
|-|-|-|
| Stage 1 CPU | 4.3% (1.0 to 10.4) | 12.9% (3.8 to 24.7) |
| Stage 1 context switches per second | 6.5 (4 to 12) | 3,759 (279 to 5,252) |
| Stage 1 memory, average | 8.0 MB (peak 11.8 MB) | 271 MB |
| System CPU busy | 12.2% (3.3 to 25.3) | 13.6% (6.1 to 24.6) |
| Stage 2 CPU | 31.7% (13 to 53) | 31.9% (21 to 72) |
| Packets dropped at the interface | 0 | 0 |
| Stage 1 CPU at the four unpaced flood phases (82,000 to 108,000 packets per second) | 75% to 82% | 48% to 53% |
| Packets the backend counted, as a share of the interface counter, at those floods | 79% to 89% | 89% to 100% |

The first session gave the same picture: Stage 1 at 3.2% against 10.8% CPU, 6
against 4,179 context switches a second, and 7.8 MB against 271 MB, with the CPU
order also reversed at the SYN flood (78% to 80% against 54% to 55%). So these
figures replicated. Interface throughput in the standard attack phases was 4,600
to 5,400 packets per second (about 2.4 to 3 Mbit/s) and the two runs saw the same
rate in each phase to within a few percent.

### Latency

| Median across phases (ms) | Kernel | libpcap |
|-|-|-|
| Handoff from the sensor to Stage 2 | 43 (first session 30) | 12 (first session 5) |
| Inference (frame build, Random Forest, Isolation Forest) | 32 (28) | 30 (28) |
| Window close to rule applied | 72 (45) | 45 (30) |
| One enforcement call | 0.05 to 0.10 | 0.04 to 0.09 |

The kernel backend's handoff was longer than libpcap's in both sessions, and in
most attack phases by 1.5 to 12 times (in the Normal and Flash Crowd phases the
two were close or libpcap was longer). This run does not show why. Inference took
about the same on both. The libpcap run had rare, large stalls that a mean
hides: in the second session one phase (`normal_flashcrowd`) had a mean handoff
of 2.8 s and a 25 second maximum, and Stage 1 logged three IPC writes to Stage 2
failing with "Resource temporarily unavailable" (the socket to Stage 2 was full,
so Stage 2 was behind). The first session had one such stall per run around
Stage 2 restarts. With inference at 30 ms a window and six targets, Stage 2
handles windows one after another, and the run shows what happens when it falls
behind. Attack start to first block was 0.4 to 1.3 s for the jittered attacks
(libpcap never blocked `single_mp`, it rate limited it) and 5.7 to 9.1 s for the
unpaced floods, apart from `mp_flood` on libpcap, where the first block came 90 s in.

### Switching, rollback and calibration

| Figure (second session) | Kernel | libpcap |
|-|-|-|
| Capture attached after the restart | 1.60 s | 0.13 s |
| First capture status line | 6.6 s | not seen within 60 s |
| Calibration | 1,209 s | 1,163 s |
| Floors derived | rate 2.3, entropy 0.0780 | rate 2.2, entropy 0.0787 |
| Restart to apply the floors | 7.0 s | 5.3 s |

The rollback restored `tuning.env` byte for byte, the sensor came back in the
kernel backend with XDP attached, and all six checks passed (attach after 1.72 s,
first status after 6.76 s). The first session's figures were the same to within
0.1 s.

The libpcap first status line is not a readiness measure. That line is logged
only when a packet arrives, and generators are stopped at the switch, so it
waited for Normal traffic (16.2 s in the first session and past the 60 s limit in
the second). Read the attach time for the restart.

### Detection (second session)

- The backends agreed on whether a DDoS verdict was issued in 14 of 17 phases and
  on whether enforcement acted in 17 of 17. Enforcement matched the expected
  outcome in 15 phases on each backend, and the two misses are the Flash Crowd
  phases, where both backends acted.
- DDoS verdicts stayed rare, and the rate limit and block tiers did most of the
  mitigating. In the sweep phases that add Normal traffic to an attack, DDoS
  verdicts were 0 for every attack type on both backends while blocks and rate
  limits continued.
- Flash Crowd is where the system errs. The `hot` variant (one source far above
  the rest, with Normal traffic) drew 26 DDoS verdicts on kernel and 65 on
  libpcap, and rate limits of 725 and 620. The even variant drew 2 verdicts and
  14 rate limits on kernel and 24 verdicts and 522 rate limits on libpcap. In the
  first session the `hot` variant drew 34 and 15 verdicts. The training data has
  no concentrated legitimate crowd, and the even variant's libpcap result
  suggests that even it can be misread at these rates. The interface rate of the
  even variant differed between the runs (about 1,000 against 600 packets per
  second), so the two are not identical loads.
- Every attack type was mitigated on both backends, including `mp_flood`, which
  now sent about 100,000 packets per second. Verdict counts differ by type and
  backend: `mixed` 53 and 53, `shapeb` 23 and 22, `syn_flood` 58 and 0,
  `mp_flood` 0 and 89, `single_mp` 57 and 93 (kernel and libpcap). The unpaced
  floods produced verdicts on one backend and none on the other, which shows how
  much the verdict count depends on timing at those rates.
- In an attack-only phase of the first session both backends rate limited the 97
  Flash Crowd addresses from the phase before. The cause was found afterwards:
  see "Flow snapshot" below.

### Entropy (second session)

The attack's 35 source addresses put its entropy well below Normal's. On flagged
windows the mean entropy was 0.81 to 0.85 for the jittered distributed attacks
alone, 0.61 to 0.72 with Normal traffic added, and 0.000 for the single source
attack alone (0.13 to 0.14 with Normal). Entropy took part in 57% to 63% of the
flagged windows when a jittered distributed attack ran alone and in 87% to 95%
once Normal traffic was added; the same shift showed in the first session (49% to
66%, then 83% to 99%). The unpaced floods kept mean entropy at 0.90 to 0.97
alone, with entropy involved in 4% to 37% of flagged windows, and 73% to 97% with
Normal traffic added.

### Problems found

- **The egress interface fault (first session).** `ens256` belonged to a
  NetworkManager profile set to DHCP with a static address added, and no DHCP
  server answers on that network. Each activation failed after 45 seconds, the
  interface lost its address and the route to the targets, and after three
  attempts NetworkManager waited five minutes. While it was down the gateway
  could not forward, so the targets received nothing, the egress counters read
  zero and the dashboard showed all incoming traffic as not reaching the target.
  A NetworkManager restart gave about two minutes of forwarding. The interface's
  own counter followed the cycle sample for sample (egress traffic in 35 of 35
  samples during three activation attempts and 1 of 58 during the backoff). It
  affected both backends (45 failed activations in the kernel run's window, 66 in
  libpcap's, 32 after the session with no restarts) and the runs differed because
  NetworkManager was restarted 16 times in the kernel window and 31 times in the
  libpcap window. The profile was changed to `ipv4.method manual` with IPv6 off
  on 2026-09-19 at 13:52 UTC, and the second session had no NetworkManager event
  for the whole run. The benchmark now refuses to start when the egress interface
  has no address, and the report warns about a phase with legitimate traffic where
  more than 20% of the sample intervals had incoming traffic and no egress.
  Separately, the vmxnet3 driver reinitializes `ens192` at every XDP attach and
  detach, and NetworkManager logged nothing for `ens192` at those moments, so
  this run does not show that it matters.
- **`mp_flood` sent nothing in the first session.** `attack_mp` had a `#!/bin/sh`
  line and uses `mapfile`, which busybox `sh` does not have. The shebang is bash
  now and the second session shows the attack running.
- **The analysis mixed the two libpcap capture threads.** With an egress
  interface the sensor logs status lines for both interfaces and the lines
  interleave, and the analysis read them as one series. It also credited a
  previous phase's traffic to a phase after a quiet gap. Both are fixed. The
  egress stall warning applies only to phases with Normal or Flash Crowd traffic,
  because the firewall drops an attack-only phase's traffic by design.
- **Manual changes during a session.** In the first session NetworkManager was
  restarted by hand 47 times as a workaround for the egress fault. The second
  session had none.
- **One run per backend.** See [known-gaps.md](known-gaps.md) for the
  run-to-run spread this leaves open.

### Follow-up on the open findings (2026-09-19)

These come from the two sessions above, the gateway's capture files and models,
and a replay of the captured windows. Nothing here needed a new run.

- **Stage 2 falling behind.** One cause is confirmed. `auto_label.py` held the
  capture file lock for a whole read, score and rewrite pass and scored one row at
  a time. `ipc_receiver.py` waited on that lock inside its receive loop, so the
  IPC socket filled and window handoff jumped from milliseconds to tens of
  seconds. In the second session the only auto-label run (15:27:07 to 15:30:50,
  3 min 42 s of CPU) matches the stalls logged at 15:28:26, 15:29:44 and 15:30:49.
  A run on the gateway at 16:43 to 17:01 took about 18 minutes for a
  50,000 row queue. Scoring the same 50,000 rows in one batch per model takes 2.0
  seconds on the workstation and stages the same 21,867 rows as the gateway run.
  The job now takes the lock only to read the file and to swap in the result with
  any rows appended meanwhile, and the receive loop tries the lock without waiting
  and queues rows in a bounded buffer.
- **A stall with no auto-label run.** The libpcap run stalled from about 15:45:40
  to 15:46:08 (handoff maximum 24.7 s). Stage 2 used about 7 CPU ticks per 5
  seconds in that stretch against about 200 around it, so it was waiting and not
  computing, and its log has nothing between 15:45:40 and 15:46:07. It then used
  about a full core to catch up. The burst of 97 rate limits at 15:46:09 ran at
  about 2 ms each after the stall ended, so that is a consequence. What Stage 2
  waited on is not identified. Stage 2 now records the time it spends handling
  each window (`busy` in the latency summary) and logs any window that takes a
  second or more, which separates a stall inside Stage 2 from windows arriving
  late.
- **Flow snapshot.** Stage 1 writes every flow to every protected host into one
  file about every 10 seconds, and Stage 2 read all of it on each DDoS window,
  whatever host a flow targeted and however old the snapshot was. The aggregate
  cap fallback therefore rate limited flows to other hosts and flows from the
  phase before, which explains the 97 Flash Crowd addresses limited in an
  attack-only phase. Enforcement now keeps only flows to the window's victim and
  ignores a snapshot older than 30 seconds.
- **Concentrated Flash Crowd.** The captured hot variant windows were replayed
  through the deployed RandomForest and the safety overrides. The RandomForest
  called them DDoS. The overrides changed no verdict. The hot windows have a
  dominant source share of 0.2 to 0.3 (median 0.21 to 0.32 per run) where the Flash
  Crowd training rows have 0.03 to 0.09, so a shallow forest reads them as concentrated.
  `scripts/label_from_benchmark.py` labels captured windows from the traffic the
  benchmark recorded for each phase. Adding one session's labeled rows (Normal, Flash
  Crowd and DDoS windows, repeated 5 times) to the training set and testing on the other
  session, hot and even Flash Crowd windows called DDoS fell from 39 of 45 to 3 of 45
  and from 20 of 27 to 0 of 27 (depth 5). DDoS windows in the attack phases were
  still called DDoS (20,099 of 20,099, and 5,906 against 5,982 of 6,217).
  These are small, biased sets, since the capture files hold only windows the
  models called DDoS or doubted, so the figures show the direction and need the
  final run to confirm them.
- **Depth and the confidence gate.** The depth rule picked depth 3 because depths
  3 to 5 tie at 0.997 accuracy. At depth 3, 75% of correctly classified held-out
  rows reach 0.90 confidence, and 64% of the correctly called live DDoS windows do.
  Depth 6 gives 88% and 96%. The rule now prefers the depth that clears the gate
  more often among depths that tie on accuracy, and picks depth 6 on the current
  training set with 0.995 accuracy.
- **Isolation Forest flag rate.** Under the deployed tuning the Isolation Forest
  flagged 0.3% to 1.2% of Normal windows and 0.0% to 1.7% of Flash Crowd windows in
  the four runs (1 to 3 of 257 to 300 windows in Normal, 15 of 876 at most in Flash
  Crowd). The 100% and 27% figures came from the training set and the deployed sigma floors
  disagreeing. The model retrained on 2026-09-19 at 16:43 has not been measured live.
- **Egress against ingress.** In the second session legitimate phases had egress
  packets at 94% to 100% of ingress on both backends. The 2.4 times gap recorded
  in August does not appear. The attack phases show 7% to 11%, which is the
  firewall dropping the attack.
- **Entropy variance.** `sigma_h` takes 20 distinct values in the 50,000 captured
  DDoS windows, and six of them cover 93%. They are the entropy floors and ceilings
  that different calibrations set (0.078 and 0.0787 are floors and cover 56% of the
  windows, 0.2263 to 0.2369 are ceilings). The floor comes from the spread measured
  across 33 clean windows per host during calibration, so a window sitting on it is
  at the measured baseline spread. Its weight in the RandomForest is 0.15%.
- **A torn row.** The gateway's `anomalous_capture.csv` holds one row of 18 fields,
  two rows interleaved, written on 2026-09-18 at 13:47. It made every auto-label run
  log a warning. Rows with the wrong column count are now dropped, and rows with a
  non-finite value stay out of the models.
- **Auto-labeled rows and the gate.** The 21,867 rows staged on the gateway are all
  labeled DDoS. 7,567 fall in attack-only phases, 14,297 in phases that mix attack
  with other traffic, and 3 in Flash Crowd phases. Of the at least 108 Flash Crowd
  window verdicts captured as DDoS, 3 passed the agreement and confidence gate.
- **Why every staged row is DDoS.** The two capture files that hold scorable rows
  are `ddos_capture.csv`, which only ever receives windows the RandomForest called
  DDoS, and `anomalous_capture.csv`, which receives windows the Isolation Forest
  flagged. Routine Normal and Flash Crowd windows enter neither, so the labeling
  pass has no path to a Normal or Flash Crowd row from ordinary traffic. On the
  gateway's 2026-09-19 files the DDoS capture yielded all 21,867 staged rows and the
  anomalous capture yielded none: 35,996 of its 49,999 rows are zero-traffic windows
  (all six traffic fields exactly 0.0), which are never labeled, and none of the
  other 14,003 reach 0.90 confidence in the RandomForest. Zero-traffic windows are no
  longer written to the anomalous capture. Rows labeled from benchmark phases fill the
  gap (`scripts/label_from_benchmark.py`).


### Third session, after the fixes (2026-09-19 22:22 to 2026-09-20 00:32 UTC)

This session (`session_20260919T222223Z/`) ran with the retrained models (the training set plus 176 rows labeled from the earlier benchmark phases, depth 6) and the Stage 2 fixes above. Its kernel run is not usable for detection, and its libpcap run is clean.

- **The kernel run had a stray generator.** From the start of warm-up to about 23:02, 4,600 to 6,800 packets a second reached the gateway (an interrupted earlier attempt at 20:28 had left a generator running; the libpcap run's warm-up carried 56 to 78). Calibration ran 1,810 seconds and every target spent 47% to 92% of the sample flagged, so it learned a rate floor of 209.3 against 2.5 for libpcap. The `normal` and `flash_crowd` phases show 289 and 285 DDoS verdicts, 1,517 and 1,501 rate limits and about 3,600 firewall drops a second, and every later kernel phase ran under the 209.3 floor. Kernel figures for detection from this session are not comparable, and the resource figures for the later phases ran under a different calibration from libpcap's. The benchmark now stops every generator and refuses to start on a busy interface (`IDLE_INGRESS_MAX_PPS`).
- **The Flash Crowd fix worked on live traffic (libpcap run, clean).** The `hot` variant with Normal traffic drew 2 DDoS verdicts and 29 rate limits, against 65 and 620 in the second session. The even variant drew 2 and 34, against 24 and 522. Normal drew 0 verdicts and 0 actions. The remaining rate limits are the designed precaution on a concentrated crowd's dominant source.
- **The Stage 2 stall from the auto-label job is gone.** The job ran five times in the session, taking 3 to 10 seconds of wall clock each (3 min 42 s before), and the intervals around the runs at 23:12:59 and 00:15:39 have a handoff maximum of 485 ms or less.
- **A different stall remains, and it is now placed.** In the kernel run Stage 2 spent 15.5 seconds handling one window at 22:37:41 with no CPU use (inference 31 ms) while a flood of 23,000 enforcement calls in 30 seconds was under way. The slow window warning shows it was inside the handling of one window and outside every enforcement call (the enforcement maximum for the interval was 70 ms). The libpcap stall of 27 seconds at 15:45:40 in the second session has the same signature. Both fall in windows with the aggregate fallback rate limiting thousands of flows. Stage 2 now lists the time spent in inference, the database write, the flow snapshot and enforcement in that warning.
- **The kernel rerun on 2026-09-20 is not usable either.** Two drivers ran at once:
  `session_20260920T014714Z` (started 01:47) and `session_20260920T015001Z`
  (started 01:50), with their phases about three minutes apart. Each session's
  generators fed traffic into the other's phases (ingress in the second session's
  Normal phase rose from 68 to 900 packets a second at 02:20:30 and to 5,000 at
  02:22:30, before the phases that would send it, with all 35 attack addresses and
  the 97 legitimate addresses actioned), and when the first finished at 02:54 it
  removed the sampler files the second was still writing, so the second has no
  resource samples. The second also restored a baseline left by the earlier
  attempts and warmed up in 10 seconds. Neither session's detection or resource
  figures can be used. The benchmark now takes a lock, refuses to start while a
  sampler runs on the gateway, and deletes the run's baseline file at each switch.
- **The staged queue after the third session.** The gateway's staged file is
  cumulative. After a run at 01:16 with the delay set to zero it held 35,965 rows
  (21,867 from the first pass, 14,013 from the second, 85 from the third): 26,376
  DDoS, 9,480 Flash Crowd and 109 Normal. Every row within a benchmark phase agrees
  with the phase's traffic (16,341 DDoS, 77 Normal and 1 Flash Crowd, no
  disagreement), but 19,514 of the 35,965 fall in gaps, phase margins or the earlier
  September 18 runs, where no phase file survives. That includes 9,479 of the Flash
  Crowd rows, which are all from the earlier tuning regime (`sigma_h` 0.4944) and
  mostly below the training set's Flash Crowd rate range (6,328 between 100 and 173
  packets a second, where the training set's fifth percentile is 173). The rows from the
  third session are not in it yet, since the models were retrained before that
  session and a row is only eligible once both models postdate it. Merging it would
  add DDoS the models already call DDoS and Flash Crowd rows nothing can verify.
- **Next change if the step figures point at enforcement.** Each rate limit runs an `ipset` subprocess and reads two files, and the aggregate fallback does that for every flow. Batching the flows into one `ipset restore` is the next change if the per step figures point there.

### The clean comparison (2026-09-20)

The kernel run of `session_20260920T064941Z/` (06:50 to 07:58 UTC) is the first
clean kernel run of the retrained models: one driver, an idle interface before it
started (2 packets a second), a baseline learned from scratch (warm-up 200 seconds),
calibration under Normal traffic (floors 2.4 and 0.0904, 1,708 seconds), and a
sampler that kept its files. It was checked against the raw files and set beside the
clean libpcap run of the third session (`session_20260919T222223Z/pcap_run1`). The two
runs come from different sessions, so they are one run each, about 20 hours apart.

| Figure | Kernel | libpcap |
|-|-|-|
| Stage 1 CPU, phases without an unpaced flood | 0.8% to 5.9% | 3.0% to 39.7% |
| Stage 1 CPU at the unpaced floods (116,000 to 138,000 packets a second) | 72% to 79% | 44% to 50% |
| Stage 1 context switches a second, same phases | 4 to 6 | 285 to 4,844 |
| Stage 1 memory | 7.1 MB (11.4 MB at the floods) | 271 MB |
| Window handoff to Stage 2, mean per phase | 13 to 65 ms | 2.6 to 34 ms |
| Inference, mean per phase | 14 to 37 ms | 27 to 65 ms |
| Window close to rule applied, mean per phase | 31 to 94 ms | 33 to 91 ms |
| Calibrated rate floor, entropy floor | 2.4, 0.0904 | 2.5, 0.0776 |

- **The resource result holds a third time.** The kernel backend's Stage 1 uses a
  fraction of the CPU, one to two orders of magnitude fewer context switches and
  about a fortieth of the memory outside the unpaced floods, and the order reverses at the floods, as in the
  two earlier sessions. Inference was faster on the kernel run (the same Stage 2 code
  and models), most likely because libpcap's capture threads share the four CPUs with
  Stage 2, which this run does not show directly.
- **Handoff is longer on the kernel backend again** (13 to 65 ms against 2.6 to 34),
  and window close to rule applied is about even because inference is shorter.
- **Detection.** The backends agreed on DDoS verdicts in 16 of 17 phases and on
  enforcement in 16 of 17. Normal drew 14 anomaly flags, no verdict and no action on
  the kernel run. The even Flash Crowd drew no verdict and no action on the kernel run
  (2 verdicts and 34 rate limits on libpcap), and the `hot` variant with Normal traffic
  drew 2 verdicts and 6 rate limits (26 and 725 in the second session). The retrained
  models fix the concentrated Flash Crowd on both backends. Every attack type was
  mitigated (blocks, rate limits or both) on both.
- **Stage 2 kept up.** No window took a second or more, the largest handoff maximum was
  429 ms, and the auto-label job ran once during the run (4.5 seconds) with no effect. Stage 1
  logged five failed IPC writes, one at each Stage 2 restart between the attack types.
- **Caveats and limits.** See [known-gaps.md](known-gaps.md) for the
  calibration and run-to-run concerns this comparison leaves open. The
  side by side report is in
  `benchmark-live-results/combined_clean_20260920/report.txt`.
