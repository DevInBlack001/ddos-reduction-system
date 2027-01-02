# Changelog

Notable changes to the FLOD System, starting from this file's introduction at
1.1.1. Earlier releases are not backfilled here; see the git tags and
`docs/roadmap.md` for that history. Versioning and tagging follow the rules
in this repository's own contribution conventions: a patch bump is a fix, a
minor bump adds a feature, milestones are numbered separately from tags.

## Unreleased

### Added

- V16 part one, connection and flow state pressure. Both capture backends now measure six
  values per window and host: the share of TCP packets that open a connection, the share
  that close one, an estimate of distinct flows, flows per packet, the share of flows
  already alive in an earlier window and the share alive for a long time. The kernel
  backend gains the `FLOW_HIST` and `FLOW_CONF` maps and two TCP counters; the libpcap
  backend computes the same values with the same slot hash. Tunables: `--flow-slots`,
  `--flow-idle-windows`, `--flow-long-age-windows` and `--max-flow-entries`.
- The values are shown on the dashboard under Connection State and returned by the
  metrics API.
- Four traffic generators (`flow_hold`, `udp_pseudo_flows`, `syn_trickle`,
  `keepalive_clients`), `lab/run_flow_state_campaign.sh` and
  `scripts/validate_v16_flow_state.sh`, all in Lab Control.
- `docs/flow-state-scope.md`.
- `scripts/replay_pcap_phases.sh` compares the replayed verdicts with the recorded run by
  time window as well as by count (`replay_compare.py --windows`, `REPLAY_WINDOW_S`,
  `REPLAY_WINDOW_MATCH`).
- A campaign refuses to start while another one is running (a lock file, `CAMPAIGN_LOCK` to
  move it), so two campaigns can no longer restart each other's sensor or overwrite each
  other's labels.
- The campaign warm-up wait now lasts until every target has finished warming up (at least
  `WARMUP_S`, at most `WARMUP_MAX_S`). A target with little traffic needs up to 400 windows, so
  the fixed 260 second wait let short attacks end before any row was written. An idle lab
  logs no warm-up windows, so the wait also lasts at least `WARMUP_IDLE_S` (default 430)
  when none were seen. A target only warms up on windows that carry packets, so each DDoS
  session now runs background Normal traffic during warm-up and stops it after the attack,
  and so does every TTL Flash Crowd session.
  The background generators now run 1200 seconds, since a warm-up that lasts 400 seconds or more
  outlived the 400 and 600 second ones and left the capture with no traffic. Every session logs
  how many rows it wrote and how many carried traffic, and warns when there are none.
- The default `--flow-idle-windows` is 20 instead of 3. A connection held open by a
  packet every 10 to 15 seconds was forgotten after 3 silent windows, so the long lived
  share and persistence read 0 for it in every captured session.
- A live training label of 255 writes no row for the window, so a campaign can leave out the
  ramp and the tail of a generator. The protocol and flow state campaigns use it.
- A file named `backends` in the dataset output folder overrides the backend list of
  `lab/run_dataset_campaigns.sh`.
- `lab/run_dataset_campaigns.sh` runs the capture campaigns in order for each backend, and
  `CAPTURE_MODE` in `lab.conf` chooses the backend a campaign captures with.
- The second victim holds four more destination addresses (`VICTIM2_ADDRS`, restored at boot).
  `scripts/prepare_benchmark_lab.sh` adds them to the target lists on the attacker and crowd
  hosts and checks them, and the capture campaigns (`VICTIM2_ADDRS` in `lab.conf`) target and
  protect them too.
- `traffic-gen/scenarios/proto_traffic`, one generator for ICMP, UDP, SCTP, GRE and ESP in
  Normal, surge and flood shapes, and `lab/run_protocol_campaign.sh` to capture them.
- The training CSV carries the six protocol shares, and the trainers add them and the six flow
  state values to the feature list when a CSV has all of them.

### Changed

- The sensor to Stage 2 message grows from 224 to 272 bytes and its protocol version goes
  from 3 to 4. Update Stage 1 and Stage 2 together, and rebuild the eBPF object.
- Stage 2 builds each model's input from the columns the model was trained on, so models from
  before and after V16 both run.
- Automatic labeling stops scoring (and still trims) while a loaded model reads V16 columns.
- The `--train-csv` file gains twelve columns before `label`, which stays the last column. The sensor refuses to append to a
  file with a different header.

## 2.10.0, 2026-12-31

### Added

- The benchmark report has a "Check details" section: the flood phases below the recall limit
  (with the share on received windows only), the phases above the probe loss limit with their
  probe counts, round trip times and packets in and out, and the calibrated floors when the
  backends differ.

### Changed

- The benchmark report's network card drop check is a share of the interface packets (default
  at most 0.1%, `--max-nic-drop` on `scripts/make_benchmark_report.py`) where it used to fail on
  any single dropped packet. The report shows the share and the packet count.
- The benchmark report splits the attack recall check. Flood attacks keep the 90% limit. The
  disguised types (low and slow, concentrated low rate, fingerprint chaos, slowloris) are
  listed on their own line without a limit until V17.
- The benchmark report's phase table has "new blocks", "first block" and "dropped per second"
  columns, and the settings table names the firewall backends in use.
- `scripts/validate_loss_correlation.sh` makes the small buffers lose packets by pausing the
  sensor (`STALL_MS`, default 900, every `STALL_EVERY` seconds, default 4) during the flood.
  The busy loops (`HOGS`) are off by default, since they produced loss in one run of seven.

### Fixed

- The benchmark analysis reads the sensor's current status lines again: the libpcap line with
  `kernel_received` and `kernel_dropped`, and the kernel line that names several interfaces.
  The "interface packets seen" check had no figure before, and the capture counts now cover
  every ingress interface.
- The benchmark's network card drop check no longer counts packets the XDP program dropped on
  purpose. The sampler records `ingress_xdp_drops` from the driver and the analysis subtracts it.
- `scripts/benchmark_live.sh` writes the PDF report with the Stage 2 environment when it exists,
  and the packet recording is compressed once.
- `traffic-gen/scenarios/wide_crowd_surge` caps the number of client loops (`MAX_CLIENTS`,
  default 400), so a wide address pool cannot overload the crowd host.

### Added

- `FIREWALL_SELECTION` in `scripts/benchmark_live.sh` (`all`, `auto` or backend names). The run
  enforces through the chosen backends and restores the gateway's own choice afterwards.
- The benchmark's phase snapshots read the nftables drop counters and the driver's XDP drop count
  as well as iptables, so the firewall drop figures cover the backends in use today.
- `scripts/replay_pcap_phases.sh` replays the phases of a recorded benchmark run into the
  gateway and compares the verdicts with the recorded run, with `scripts/pcap_slice.py` and
  `scripts/replay_compare.py` as its helpers. A phase fails on an unexpected or missing block,
  a `tcpreplay` error or a damaged recording. It has a Lab Control entry.
- Optional packet recording in `scripts/benchmark_live.sh` (`RECORD_PCAP`, default off). It
  records the ingress interfaces on the gateway with rotating, gzipped files under a total
  cap (`MAX_PCAP_MB`, default 1500), writes a phase manifest and copies both into the run
  folder. See `docs/benchmark-backends.md`.
- Benchmark PDF report. `scripts/make_benchmark_report.py` writes `benchmark_report.pdf` into a
  finished benchmark folder: a plain summary, the backends and settings, pass or fail checks,
  result tables, diagrams with short captions, the limit ladder and client view when recorded,
  and the spread across sessions for repeated runs. It uses the light theme of the incident
  report, renders with WeasyPrint and shows "Not recorded in this run" for missing data.
  `scripts/benchmark_live.sh` and `scripts/benchmark_repeat_sessions.sh` call it as their last
  step, and a failure to render never fails the benchmark.
- `--date YYYY-MM-DD` option (repeatable) and `--list-dates` of the report generator. Both report
  playbooks in Lab Control list the available dates as tick boxes, so several days can be
  reported in one run, newest first. Manifest parameters gain a `date` type and `options_from`.
- The report playbooks can write to `~/Downloads` (a leading `~` is expanded, and the
  Downloads folder, or `LABCTL_EXPORT_DIR`, is the one place outside the repository a Lab
  Control path parameter may name). With `--out`, every PDF is written to that folder.
- `--backfill` mode of the report generator: one PDF per past benchmark from
  `benchmark-live-results`, the saved figures in `docs/data` and the Lab Control benchmark runs,
  with a validation table saved as `backfill_summary.md`.
- Lab Control shows a Report (PDF) button on the Results page, served by a new run file
  download route. Two playbooks, `make-benchmark-report` and `make-benchmark-report-backfill`,
  run the generator, and playbook outputs may use a `*` pattern that copies the newest match
  written during the job.

## 2.9.0, 2026-12-29

### Added

- Benchmark coverage sweep. With `COVERAGE_SECS` above 0, `scripts/benchmark_live.sh` runs
  every Normal and Flash Crowd type the capture campaigns generate (four Normal profiles,
  plain NAT, dense NAT and wide surge crowds, each crowd alone and with Normal traffic) as
  its own phase on both backends, and eight more campaign attack types join the attack
  sweep (low and slow, pulse, protocol shift, fixed port, fingerprint chaos, concentrated
  flood, concentrated low rate, slowloris). The report counts the coverage phases that drew
  a DDoS verdict, each of which is a false positive.
- The benchmark report lists every ingress interface the sensor reported above its own
  normal in each phase.
- Lab Control, documentation, wiki and explainer describe the coverage sweep.

### Fixed

- The benchmark's backend switch no longer adds an interface the sensor's service unit
  already lists. On a gateway installed with interface lists the duplicate made the sensor
  refuse to start, and the benchmark stopped at its first step.
- The backend check after a switch to libpcap reported a failure although the sensor was
  running libpcap. It searched the journal from the moment the unit became active, which
  under libpcap is 30 seconds after the sensor starts (the unit waits for a map that the
  libpcap backend never creates). It now searches from the process start.
- A slow stop of the generators was counted inside the phase before the gap. On a loaded
  generator host the stop took up to 14 minutes and stretched two coverage phases per
  backend to 6 to 14 minutes. The gap is now marked before the generators stop, and the
  analyzer cuts a coverage phase from an earlier run to its observation time.

## 2.8.2, 2026-12-29

### Fixed

- Empty windows taught the entropy baseline. An empty window reads entropy 0.0, and it was
  fed into the fast and slow entropy baselines, during warm-up and after it, and into the
  peacetime reference, so every idle period pulled the baseline mean down (0.97 to 0.66 in one
  lab capture) and widened its spread until the lower floor went negative. The same
  window also counted as a real entropy anomaly at the cooldown decision, which kept the
  cooldown armed through quiet periods. Windows below `--entropy-learn-min-packets`
  (new, default 5) no longer update the entropy baseline, and the cooldown decision now
  uses the same `--entropy-min-packets` gate as the flag. A target that sees too few busy
  windows leaves warm-up after `--warmup-max-windows` (new, default 400) windows, and a
  young entropy baseline learns without the outlier gate until it has 200 samples.

### Added

- `scripts/validate_empty_windows.sh` and a Lab Control entry for it: warms a baseline on
  legitimate traffic, idles the sensor and checks that the entropy mean, its spread and
  the cooldown hold (5 of 5 checks in the simulated lab environment).
- `--entropy-learn-min-packets` and `--warmup-max-windows` settings, documented in
  `docs/detection.md` and the wiki.

### Changed

- Comment and documentation wording, table separators and headings follow the project's
  formatting rules.

## 2.8.1, 2026-12-29

### Fixed

- The entropy chart on the dashboard and the usual floor in the PDF incident report
  could show a floor below zero when the entropy spread was wide. The floor is now
  held at zero and the chart axis starts at zero. A window with no packets is drawn
  as a gap in the entropy line, since it has no entropy.
- Merged detection could hide interface specific behaviour. It is now tested
  deliberately (`scripts/validate_v15_isolation.sh`, with its Lab Control entry and
  `traffic-gen/crowd/udp_flood.py` for the reverse arrangement): an attack on one
  ingress interface while the other carries legitimate traffic, then the reverse.
  Every ingress interface also keeps its own rate baseline and is reported as unusual
  when its rate passes its own mean plus `--interface-k` standard deviations
  (default 4.0) after `--interface-warmup` readings (default 120), so a surge is
  attributed to its interface even when the merged total hides it. The sensor logs a
  warning, the Interfaces page has a column "Against its own normal", and the report
  has an "Above normal" column. Enforcement still comes from the merged window. The
  baselines are saved with the others, so a restart keeps them. The isolation
  validation passed 24 of 24 checks on both backends in the simulated lab environment.
- The hard limit of 32 interfaces per side is now `--max-interfaces <N>` (default 32,
  at most 256), which also sizes the per interface eBPF maps. Stage 2 accepts up to
  512 report records (`FLOD_READINGS_MAX_RECORDS` lowers it).
- The Lab Control run dialog showed raw DOM text (`[object HTMLDivElement]`) and the
  word "null" for a playbook with parameters.
- The Lab Control walkthrough had no pace and only listed the stages by default. It
  now steps on a timer (`--auto`, default 6 seconds), runs its demo commands on the
  gateway over SSH, and the version step no longer calls an endpoint that needs a
  login.
- The PDF report heading "Targets behind the bridge" reads "Protected targets".

### Changed

- The interface report is version 2 (`FLOU`): 64 byte records that add a flags byte,
  the interface's own mean rate and its boundary. A sensor and a Stage 2 from
  different releases refuse each other's reports with a clear message.

## 2.8.0, 2026-12-28

### Added

- Pause and resume for the training capture campaign. `lab/pause_campaign.sh`
  requests a pause that takes effect at the next session boundary, and
  `lab/resume_campaign.sh` continues with finished sessions skipped and the
  remote training CSV kept. Progress is tracked by `lab/campaign/progress.sh`.
  Both are listed in Lab Control.
- Capture on several ingress interfaces at once, on both backends. `--interface`
  and `--egress-interface` repeat or take a comma list, and `install.sh` accepts
  the same. One capture thread per interface (libpcap) or one XDP attach per
  interface (kernel) feeds one merged window per protected host, so detection is
  unchanged.
- Per interface readings: packets, rate and (libpcap) loss for every ingress and
  egress interface, sent as a second frame type (`FLOU`, version 1) on the sensor
  socket, and served by `GET /api/interface-readings`. The Interfaces page shows
  each interface with its role and share beside the merged reading.
- `IFACE_IN` and `IFACE_OUT` eBPF maps that count packets per interface index.
- A third lab network, `lab3`, with a second crowd link, 96 source addresses and
  policy routing, set up by `scripts/prepare_benchmark_lab.sh`.
- `scripts/validate_v15_interfaces.sh` and its Lab Control entry.
- A fourth lab network, `lab4`, with a second victim (`victim2`, 192.168.17.20,
  port 8080) behind a second gateway egress interface (`enp9s0`). The lab alias
  boot service gained a `ROUTES` setting, and `scripts/prepare_benchmark_lab.sh`
  sets the second victim and the routes up.
- `scripts/validate_v15_egress.sh` and its Lab Control entry: two egress
  interfaces measured at once on both backends, with Stage 2 stopped for the run
  and its blocks cleared, so enforcement cannot hide the reading.
- Live benchmark support for multi interface capture: `EXTRA_INGRESS_IFACES`
  adds one `--interface` flag per extra interface for each run, the idle check
  and system sampler cover them, and the analyzer reports a Per interface
  readings section (median pps and share per interface and phase).
- Live benchmark support for several egress interfaces: `EXTRA_EGRESS_IFACES`
  adds one `--egress-interface` flag per name and sets the sensor's victim list
  from `TARGET_IPS`; the sampler records the extra transmit counters.
- The PDF incident report is now a full operations report for a NOC or SOC team:
  a Summary block, System performance (host and per process CPU and memory, load,
  and latency p95 as averages and peaks over the report window), Receive loss, and
  Capture interfaces (every interface with its side, average and peak rate, share,
  packets seen and average and peak receive loss over the whole report window, then
  the merged ingress and egress rows), beside the existing incident content. Latency
  p95 shows "Insufficient samples" when a summary had fewer than 20 windows, and a
  stale p95 is cleared when an interval has none.
- Kernel backend per interface loss: the sensor reads each interface's NIC counters
  (receive for ingress, transmit for egress: packets, errors and drops) and reports
  the dropped share, so per interface loss, and merged egress loss, is no longer
  unknown in kernel mode. The drops the XDP program makes on purpose for blocked
  sources, which the NIC also counts as drops, are taken out of the ingress figure
  (the sensor reads the program's drop counter), and an interval with under 100
  packets reports no loss.
- The sensor's `Interface readings` log line carries cumulative packets and loss per
  interface.
- `scripts/validate_v15_counts.sh` and its Lab Control entry: the sensor's per
  interface packet counts and loss compared with the gateway's own NIC counters on
  both backends, including a small libpcap buffer that forces real drops.
- The 28 Dec benchmark section in `docs/benchmark-backends.md`: the first session on two
  ingress and two egress interfaces, with its data (`docs/data/live_model_20261228.json`)
  and charts (`docs/images/20261228/`).
- Tests for sustained sampling (a week of 10 second samples summarises quickly,
  retention trims old rows) and for a large incident report (30,000 records and 12
  interfaces render in a handful of pages).
- The merged ingress and egress rows on the Interfaces page and in the report show a
  receive loss value: the whole-capture loss ratio for ingress on both backends, and
  on libpcap the rate weighted combination of the per interface figures.
- `system_samples` and `interface_samples` tables and `system_sampler.py`: one
  sample every 10 seconds (`FLOD_SYSTEM_SAMPLE_INTERVAL_SECS`, 0 turns it off) read
  from `/proc` and live state, with one row per interface per tick, pruned with the
  log retention.
- The sensor logs `Interface readings` at info level, every 5th report.
- `scripts/README.md`, a description of every script.
- `docs/roadmap-beyond-l4.md`, a second roadmap for the direction past Layer 4: the order
  of work, what a main system and its plugins would own, and the interface between them.

### Security

- The sensor refuses more than 32 interfaces on either side at startup. The kernel
  maps that count packets per interface hold 32 entries, and Stage 2 closes a report
  connection that carries more than 64 records.
- Stage 2 stores an interface name from a sensor report with every byte outside letters,
  digits and `_ . : @ -` replaced by `?`, and clamps a reported packet count to the
  database's signed 64 bit limit, so neither can break the sampler or reach the page.
- The three V15 validation scripts check the interface names, address lists and
  durations they put into remote commands before using them.

### Changed

- `benchmark_live.sh` calibration in apply mode no longer gives up when the first sample
  is flagged too often. It applies the floors derived from the clean windows, measures
  strictly, and repeats up to `CALIBRATE_MAX_APPLIES` (default 3) times. On the lab
  gateway three applies took every host from 28% to 51% flagged to under 10%.
- The eleven open Dependabot bumps: numpy 2.5.5, pandas 3.1.2, fastapi 0.168.4
  (Stage 2 and Lab Control), uvicorn 0.58.0, bcrypt 5.1.0, httpx2 2.18.2, env_logger
  0.11.13, crossbeam-channel 0.5.17, byteorder 1.5.1 and etherparse 0.21.2 (with the
  new ARP variant handled in a test).
- The second victim network's host is now in the crowd's Normal traffic list
  (`traffic-gen/attacker/locust.py`), so every protected host in the benchmark has a
  Normal baseline.
- The pipeline walkthrough (`docs/presentation/stages.json`) covers several interfaces,
  the firewall backends and the interface and report pages, and its enforcement demo
  shows the firewall status.
- `traffic-gen/README.md` lists all fifteen scenarios and the scripts that run them.

### Fixed

- `validate_v15_egress.sh` no longer compares the two victims flooded together with
  the rates measured alone. The attacker's output is shared between them, so the check
  now asks that each egress interface reports at least 100 pps and a quarter of the
  combined rate.
- `uninstall.sh` removes the empty `ddos-stage1.service.d` folder and an empty `/opt/flod`
  it leaves behind.
- The PDF report names its fonts in `font-family` lists instead of aliasing them with
  `@font-face` and `local()`. With DejaVu Sans installed, WeasyPrint crashed with a
  segmentation fault on Ubuntu 26.04 (Pango 1.57) while laying out the first wrapped
  line, which stopped the Stage 2 test run in CI. The time window, mode line and chart
  scale also use the word "to" and no arrow character. The report looks the same.
- The Interfaces page and the PDF report header no longer call the deployment a
  transparent bridge. FLOD only sees traffic routed through the gateway, and both now say so.
- Six Stage 2 tests no longer depend on the machine they run on (an installed `ipset`,
  a real firewall CLI, or running as root).

### Validated

- Pause and resume of the capture campaign on the lab gateway: a pause requested during
  session 1 stopped at the boundary with the services restored, and the resume skipped
  the finished session.
- Uninstall followed by install on the lab gateway with the state backed up first and
  restored, on two ingress and two egress interfaces in kernel mode.

## 2.7.1, 2026-12-28

### Fixed

- The firewalld backend reads and changes its ipset through firewalld's D-Bus
  interface with `busctl`. A block took 454 ms and 400 blocks 485 ms because each
  block started `firewall-cmd` twice; they now take 37 ms and 55 ms on the gateway.
  `firewall-cmd` is still used when a D-Bus call fails or the set holds more than
  20,000 entries, and a block is still checked against the set's own listing.
- Blocks left in the firewalld ipset by an earlier Stage 2 process never expired,
  because the ipset has no timeout and lifetimes are kept in memory. The backend now
  takes over existing entries at start up with the default 3600 second lifetime.

### Changed

- `docs/training.md` documents the cleaning rule for forged source captures, and
  `docs/lessons-learned.md` the 28 Dec capture and retrain (the v11 training set,
  135,309 rows, in the `lab-datasets-20261228` release).

## 2.7.0, 2026-12-28

### Added

- Firewall backends: `nftables`, `iptables-nft`, `ipset` (legacy tables), `firewalld`
  and `ufw`, plus an XDP block path that drops blocked sources in the sensor's
  program. Enforcement used to be fixed to ipset and iptables.
- Backend selection: `auto` (default), `all`, `ask` or a list, through
  `firewall_cli.py`, `FLOD_FIREWALL`, `GET` and `POST /api/firewall/backends` and a
  Firewalls card on the Firewall page.
- A monitor that restores each backend's hook and entries after a firewall reload or
  a replaced XDP map.
- `scripts/pin-block-map.sh`, run by root after each sensor start, to pin the XDP
  block map where Stage 2 can open it.
- `scripts/validate_firewall_backends.sh` and its Lab Control entry, and
  `stage2/firewall_selftest.py` for per backend live checks.

### Changed

- Switching backends empties the old backend's entries and removes its hooks.
- The benchmark scripts read and empty enforcement state through the firewall CLI.

## 2.6.1, 2026-12-27

### Fixed

- The Feature correlation card on the Auto Label page stayed on "Loading..." until the
  label menu was changed, because the page never requested it on load.

## 2.6.0, 2026-12-27

### Added

- A source by protected host heat map on the Traffic page (`/api/heatmap`): the logged
  windows of the busiest sources over the last hour.
- A feature correlation view on the Auto Label page (`/api/training/correlation`), for
  all rows or one label of the training set.
- `scripts/validate_single_ttl_spoof.sh` and its Lab Control entry: a forged source
  flood with one TTL and one TCP window on each capture backend, checking that most
  flagged windows get a DDoS verdict.
- `lab/training_data_merged_v10_20261227.csv` (133,147 rows) and
  `lab/spoof_training_20261227_clean.csv` (3,830 rows): 12 forged source sessions, 6
  with one TTL and window and 6 with a second attack tool, added to the 25 Dec set.

### Changed

- The Trim DDoS to cap button and `scripts/trim_ddos_class.py` drop the most redundant
  DDoS sessions first instead of choosing at random, never drop the last session (the
  old trim could empty the class when one session was larger than the cap), show a
  preview, ask for confirmation and write a dated backup before changing the file. The
  script no longer takes `--seed`.
- The Random Forest, the second model and the Isolation Forest were retrained on the
  new set with their cached hyperparameters (Random Forest held-out accuracy 0.908,
  second model 0.922, Isolation Forest DDoS outlier rate 61.6% at a 4.0% benign rate).

### Fixed

- `lab/campaign/spoof.sh` killed its own ssh shell with `pkill -f`, so its check that
  no flood process was left never ran.

### Notes

- In the simulated lab environment a forged flood with one TTL and one TCP window drew a
  DDoS verdict on 33.6% (kernel) and 7.0% (libpcap) of flagged windows on 27 Dec. After
  the retrain the same phase gave 99.1% and 73.3% (alone) and 99.8% and 97.6% (with
  Normal traffic), one run per backend. See `docs/benchmark-backends.md`.

## 2.5.1, 2026-12-27

### Fixed

- The packets a victim limit dropped were never counted, so the live benchmark showed 0
  firewall drops for forged source floods. Stage 2 now logs the count when it releases
  a limit, and `analyze_live_benchmark.py` totals it per phase.
- Under a victim limit the per flow fallback kept rate limiting every forged address for
  an hour, filled the rate limit set and logged a warning and sent an alert on every
  window (265 warnings in 45 seconds on the gateway). It now stands down for a host a
  limit already covers (15 warnings in the same flood).

### Added

- `scripts/validate_victim_limit.sh` and its Lab Control entry: a live flood on the
  gateway checking that a limit is installed, drops packets, cuts forwarded traffic and
  is released, with no limit during Normal traffic.

## 2.5.0, 2026-12-27

### Added

- V13, attacker resistant source counting. Past `--max-sources`, sources go to a
  Count-Min Sketch (random row seeds) and promoted heavy sources to an exact set,
  on the kernel backend (eBPF maps `SKETCH`, `HEAVY`, `SOURCE_TAIL`,
  `TAIL_BY_VICTIM`) and the libpcap backend (`stage1/src/sketch.rs`). Entropy reads
  the exact counts plus the estimated tail, and the dominant source is still found
  after the table fills. New flags `--sketch-width` and `--sketch-promote-packets`.
- `scripts/validate_v13_sketch.sh`.
- A victim limit for forged source floods. After `victim_limit_windows` (default 3)
  DDoS windows in a row with no source blocked, Stage 2 caps the protected host with
  a per host `hashlimit` rule for `victim_limit_duration_seconds` (120). The cap is
  `victim_limit_multiplier` (5) times the host's calm rate, never below
  `victim_limit_floor_pps` (500). The rule is removed on expiry and any a previous
  Stage 2 left behind are cleared at start.
- A per source ceiling on the block bar, `block_rate_source_multiplier` (10) times the
  calm rate of one ordinary source, so a paced attack source is blocked when the
  host's calm rate has risen with a crowd.
- The firewall page shows the five new settings.
- `lab/campaign/attack_raw_spoof`, a second forged source attack tool with six TCP
  stack profiles, and the `mixed` mode of `attack_rand_spoof` and `spoof.sh`, for a
  capture with more than one TTL and attack tool.
- `scripts/run.sh` takes `--sketch-width` and `--sketch-promote-packets`.
- Lab Control lists `validate_v13_sketch.sh`.

### Changed

- `update.sh` starts both services at the end of every update, including a service
  that was stopped when it began. It refuses to start with under 1,500 MB free
  (`FLOD_UPDATE_MIN_FREE_MB`), and puts the previous sensor binary back when the
  eBPF object fails to build, so the binary and object stay a matching pair.
- The installer tests stop after the argument checks (`FLOD_ARGS_CHECK_ONLY`), so
  running them as root no longer runs the real `update.sh`.

- A full kernel source table is no longer reported as receive path loss (V12), since
  the sketch summarises the sources past it. `scripts/validate_v12_loss.sh` now uses
  real libpcap drops for its loss checks.
- `--max-sources` also bounds the libpcap backend, per protected host. Its default is
  unchanged, so no existing deployment needs a flag.
- The libpcap backend no longer keeps an unbounded per source map for the window.

## 2.4.0, 2026-12-25

### Added

- `scripts/make_model_charts.py`: accuracy, recall, confusion matrix and Isolation
  Forest charts of the deployed models.
- `lab/training_data_merged_v9_20261225.csv` (129,317 rows, the set the 25 Dec models
  were trained on) and `lab/spoof_training_20261225.csv` (the 1,584 randomized source
  spoof rows it adds to the v8 set).

### Notes

- On 25 Dec 2026 the releases from 1.7.0 up were renumbered so that every patch
  carries only fixes and every feature is a minor bump (27 tags changed; the
  release dates and the commits they point at did not). The old and new numbers
  are in the table in `docs/lessons-learned.md`. Changelog dates now match the
  release publish dates.

## 2.3.3, 2026-12-25

### Fixed

- Lab Control lists the benchmark statistics and chart scripts, so the manifest
  test passes again.

## 2.3.2, 2026-12-25

### Fixed

- Tier 3 and Tier 4 write one `ipset restore`, one database transaction and one
  log line per window, so Stage 2 no longer falls behind the sensor under a
  randomized source flood (handoff latency 130 to 380 ms, was up to 55 s).
- The per source block bar is held while Stage 1 has the target flagged, so a
  baseline that accepts a long flood no longer lifts the bar above every source
  (the multi-port flood phases draw blocks again). The calm rate takes only
  windows Stage 1 had not flagged.
- The network path shift stage shapes every generator host (`ssh -n` in the host
  loop), and the spoof campaign stops `hping3` reliably on the busybox host.
- Models retrained with randomized source spoof sessions: the spoof flood is now
  given a DDoS verdict on 16 to 100% of windows, against 0 to 38 verdicts.

### Added

- `block_bar_max_rise_ratio` enforcement setting (default 1.0) on the Firewall
  page.
- `scripts/make_benchmark_charts.py` and `scripts/parse_live_model_stats.py`:
  charts of a live benchmark and of the models as they ran.

## 2.3.1, 2026-12-25

### Fixed

- The live benchmark analysis counts one DDoS verdict per window and splits
  lapsed bins, so verdict shares no longer reach 200 percent.
- `calibrate.py --strict` refuses a biased sample even without `--apply`, and the
  benchmark passes it, so floors from a flagged sample are no longer applied.
- Auto Label scores on the portable features and floors `mean_r` live.
- The Isolation Forest is fitted on Normal and Flash Crowd rows only, with
  `contamination` chosen on held out sessions.

### Added

- Benchmark options: TTL crowd repeats, a network path shift stage, a sweep only
  attack variant list and Isolation Forest flags per phase.
- `scripts/measure_if_flags.py`, `scripts/measure_confidence_gate.py` and a
  randomized source spoofing capture campaign (`lab/run_spoof_campaign.sh`).
- `--boundary-margin-secs`, `--max-flagged-share` and `--accept-flagged`, exposed
  in Lab Control.

## 2.3.0, 2026-12-24

### Changed

- The per-source block bar's ceiling is now a multiple of each victim's calm rate (`block_rate_ceiling_multiplier`, default 20, with `calm_rate_weight` and `calm_rate_update_ratio`). The fixed `block_rate_ceiling_pps` applies until a victim has a calm rate. All three are on the firewall page.

## 2.2.0, 2026-12-24

### Added

- V12, loss-aware rate and entropy correction. Stage 1 measures receive path
  loss and scales the window rate up for it (`--loss-max-correction`). A window
  losing more than `--loss-quarantine-ratio` of its packets skips the entropy
  check and the baseline update. The dashboard shows Receive Loss.
- `--pcap-buffer-kib` sets the libpcap capture buffer (default 131072). A small
  value forces kernel drops, which the V12 validation uses to exercise the
  libpcap loss path.
- Lab Control playbook "Validate packet loss handling" runs the V12 validation
  and lists a per window loss table under Results. A second playbook runs the
  mixed Normal plus Flash Crowd capture.
- `enforcement.block_rate_ceiling_pps` (default 1000, Firewall page) caps the
  per-source block bar, so the bar cannot rise above every attacker's rate as
  the sensor's baseline follows an attack. The Class-2 line prints the bar.
- `scripts/analyze_live_benchmark.py` reports the per-source block bar range of
  each phase.
- `stage2/requirements-dev.txt` adds `httpx` for the test suite, so the three
  security header tests run instead of skipping.

### Changed

- A retrain that reuses a cached hyperparameter scores a random share of the held
  out sessions (`FLOD_LOSO_FOLD_FRACTION`, default 0.5) instead of the first
  100 by hash. Each run draws afresh and prints its seed; `FLOD_LOSO_SEED`
  repeats it. `FLOD_LOSO_MAX_FOLDS` is an optional ceiling (default none).
- The sensor wire protocol is version 3: the payload is 224 bytes with a
  `loss_ratio` field after `is_warmup`. Update Stage 1 and Stage 2 together.
- The sensor builds against `aya` 0.16 and `aya-ebpf` 0.3.
- The models are retrained on 127,733 rows that add Normal plus Flash Crowd
  sessions: RandomForest depth 10 (leave one session out accuracy 0.909, above
  the 0.90 gate), second model 7 leaves, Isolation Forest contamination 0.1.

### Fixed

- `scripts/calibrate.py` reads the per-window debug line with the new `loss=`
  field. Without this fix calibration finds no usable window and fails.
- Attack phases that mixed Flash Crowd or Normal traffic with an attack
  blocked no address because the block bar followed the baseline upward.

## 2.1.1, 2026-12-23

### Fixed

- Stage 2 writes a "Class-2 window" line for every DDoS window. It used to
  write it only while blocks were held back by hysteresis, so a benchmark
  counted 0 verdicts for phases that were being rate limited at full effect.

## 2.1.0, 2026-12-23

### Fixed

- A model that cannot be loaded (for example after a scikit-learn upgrade) is
  now reported. The Auto Label page shows "NOT LOADED" with the reason, the
  log line says Stage 2 is running on the safety rules only, and `update.sh`
  warns after restarting Stage 2. Models saved under an older scikit-learn
  must be retrained.

### Security

- Alert targets are checked on the connection itself: the name is resolved
  again, every address must be public, and the connection goes to the address
  that was checked. A name that changes its answer after the save check can no
  longer reach a private address. Redirects are checked the same way.
- The dashboard certificate made by `scripts/install.sh` carries a
  `subjectAltName` (host name, `localhost` and every IPv4 address). An older
  certificate without one draws a warning, and `FLOD_REGENERATE_CERT=1`
  replaces it.

### Fixed

- An error while handling one window no longer ends the sensor connection.
  Stage 2 skips that window, logs it and keeps reading.
- The benchmark script accepts `--rate-sigma-floor-ratio` in the calibration
  result, so calibrated floors are no longer reported as failed.

### Added

- `scripts/prepare_benchmark_lab.sh` and the OpenRC service
  `lab/vm/flod-lab-aliases`: the victim's target addresses and listeners and the
  generator hosts' source addresses now come back at every VM boot. The lab
  dashboard has a playbook for the script.

## 2.0.0, 2026-12-23

### Changed (breaking)

- The sensor to Stage 2 socket now carries an 8 byte frame header (the marker
  `FLOD`, a protocol version and the payload length) before each 216 byte
  window. Stage 2 refuses a frame with a wrong marker, version or length and
  logs the cause. A sensor and Stage 2 from different releases no longer
  exchange windows, so update both together. This is why this release is
  2.0.0.

### Added

- Dashboard: the sensor protocol version on the Interfaces page.

## 1.17.0, 2026-12-23

### Security

- The sensor to Stage 2 socket is created private (mode 0660, group
  `ddos-ipc`) and Stage 2 checks the peer account on every connection.
- Stage 2 drops a window that carries a NaN, an infinity or a value at or above
  1e15, logs it (rate limited) and keeps reading.
- The Stage 2 unit is sandboxed (no new privileges, private temporary folder,
  read only system folders, restricted address families and capabilities).
- `--max-targets` (default 1024) caps how many protected hosts get their own
  baseline when a subnet or list is set. `FLOD_BIND_HOST` sets the dashboard
  address.

### Changed

- The eBPF parser uses the `network-types` 0.2 API and bounds its header
  walks: at most two IPv6 extension headers, a bounded TCP option walk and a
  clamped transport offset, so the kernel verifier accepts the program.
- The Auto Label page keeps the Merge, Discard and Trim buttons in place while
  its lists load, and lists itself last in the sidebar like every other page.

### Added

- `scripts/validate_parser_hardening.sh` and a lab dashboard playbook: sends
  plain, IP options, fragment and short header packets and reads the kernel
  port map.
- Dashboard: a recent actions table on the Accounts page (`/api/audit`), a
  model checks panel on the Auto Label page (`/api/models/integrity`, with the
  checksum and model list state), a settings and limits panel on the
  Interfaces page (`/api/limits`), retention and export cap notes on the Event
  Log and Reports pages, and a note on alert target rules on the Alerting page.
- Lab dashboard: a playbook for `scripts/validate_datapath_integrity.sh`.

## 1.16.2, 2026-12-23

### Security

- State changing requests on a session need a same origin `Origin` or
  `Referer`, or the `X-FLOD-Request` header, otherwise 403.
- Sessions have an absolute lifetime of 12 hours
  (`FLOD_SESSION_MAX_AGE_SECS`) on top of the idle timeout.
- Error responses no longer carry exception text; the detail is logged.
- Alert webhooks must be https, and webhook and SMTP hosts must resolve to
  public addresses unless `FLOD_ALLOW_PRIVATE_ALERT_TARGETS=1`. Checked at
  save and at send.
- Manual block, unblock, whitelist, shared address, protected host and
  configuration changes log an `[AUDIT]` line with the acting user.
- An unparsable whitelist file keeps the last good list and logs an error.
- Enforcement and playbook numbers are bounded on save. The CSV export is
  streamed and capped at 100000 rows (`FLOD_CSV_EXPORT_MAX_ROWS`). The
  capacity monitor also warns on `ddos_ratelimit` above 80 percent.
## 1.16.1, 2026-12-23

### Added

- `FLOD_LOG_RETENTION_DAYS` (default 90, 0 keeps everything) purges old rows
  from the `logs` table in batches, from the existing periodic purge.
- A GitHub Actions workflow runs the Stage 2, labctl and Rust tests on pull
  requests and pushes to `master`, and Dependabot checks pip, cargo and
  actions weekly.

### Fixed

- Atomic writers use a unique temp file in the target directory, so a
  symlink planted at a predictable temp name cannot redirect a write.
- Training and the retrain check refuse a training CSV that is a symlink,
  owned by another account, or group or world writable when run as root.
- `lab.conf` accepts only known setting names, and a host or key value that
  starts with a dash is rejected before it reaches `ssh`.
- `SECURITY.md` lists the 1.15.x line as supported.

## 1.16.0, 2026-12-22

### Added

- The project's model signing key (ed25519, fingerprint
  `SHA256:xJ6fcQ/49S2KLg41w7Y59baPvdmZ4EbuM1vzjDcQaZI`) is pinned in
  `scripts/models_allowed_signers`. Model releases signed with it install
  without `FLOD_ALLOW_UNSIGNED_MODELS=1`. The next `models-*` release is the
  first one signed.

## 1.15.0, 2026-12-21

First part of the model integrity milestone.

### Added

- Published model releases are signed. `publish_models.sh` signs `SHA256SUMS`
  with the ed25519 key in `FLOD_SIGNING_KEY` (using `ssh-keygen -Y sign`), and
  `fetch_models.sh` verifies it through the new `verify_models.sh` against the
  public key pinned in `scripts/models_allowed_signers`. A replaced release
  asset can no longer install a model without the private key.

### Changed

- `fetch_models.sh` refuses a release without a valid signature.
  `FLOD_ALLOW_UNSIGNED_MODELS=1` installs it anyway after a warning. Until the
  project key is added to `scripts/models_allowed_signers` and `models-1.15.0`
  is republished signed, a fresh install needs that variable or
  `FLOD_SKIP_MODEL_DOWNLOAD=1`.
- The README, `docs/training.md` and both GitHub releases (`models-1.15.0`,
  `lab-datasets-20261219`) link to the published training set and to each other.

## 1.14.3, 2026-12-21

Third set of fixes from the 1.15.0 security review.

### Fixed

- `update.sh` restarts the services that were running when it fails after
  stopping them, so a failed update no longer leaves the gateway unprotected.

### Added

- The dashboard sends `X-Content-Type-Options`, `X-Frame-Options`,
  `Referrer-Policy` and a `Content-Security-Policy` limited to framing,
  plugins and the base URL.

## 1.14.2, 2026-12-21

Second set of fixes from the 1.15.0 security review.

### Fixed

- Enforcement refuses to block or rate limit a protected host, an address of
  the gateway, or a loopback, unspecified, multicast or link local address, so a
  forged source address can no longer turn it against them.
- Whitelist entries accept CIDR ranges and IPv6 addresses. Before, only an
  exact string match counted.

## 1.14.1, 2026-12-21

First set of fixes from the 1.15.0 security review.

### Fixed

- The installed Stage 1 binary no longer carries file capabilities. The service
  unit grants them to the service account, and a binary any local user could run
  with `CAP_BPF` could load a program of their own. `install.sh` and `update.sh`
  remove capabilities left by earlier releases.
- `fetch_models.sh` refuses a release whose `SHA256SUMS` does not list every
  model and metadata file, and downloads over HTTPS only.
- `publish_models.sh` no longer marks a models release as the latest release.
- SMTP alerts verify the server certificate when upgrading with STARTTLS.
- `uninstall.sh` removes the `ddos_ratelimit` rules and set, which it left behind.
- The retrain log's summary line reports the full evaluation figure as the peak
  after a borderline sample is rescored.

## 1.14.0, 2026-12-20

### Added

- Published portable starting models. `scripts/publish_models.sh` attaches the
  three models, their metadata and a `SHA256SUMS` file to a GitHub release
  tagged `models-<version>`, and `scripts/fetch_models.sh` (run by
  `install.sh`) downloads the newest one, verifies it and installs it into
  `/var/lib/flod` when no models exist. Lab Control has Fetch and Publish
  playbooks for both.
- Each model's `.meta.json` records its `feature_set`, and Stage 2 refuses to
  load a model whose recorded set differs from `FLOD_FEATURE_SET`.

### Changed

- The portable feature set is the default (`FLOD_FEATURE_SET=local` selects the
  raw set), and `install.sh` and `update.sh` set `FLOD_FEATURE_SET=portable` on
  the Stage 2, auto label and retrain units, so a retrain keeps the feature set
  of the starting models.

- The promotion gate no longer applies a margin to a sampled score. A sampled
  accuracy within `FLOD_GATE_SAMPLE_MARGIN` (default 0.04) of the floor or of
  the deployed accuracy less the tolerance now triggers a full evaluation of
  the remaining held out sessions in `train.py` and `train_second_model.py`,
  and the gate decides on the full figure. This closes the known gap from
  1.14.0 and replaces its looser gate.

## 1.13.0, 2026-12-20

### Added

- Lab Control (`scripts/labctl.sh`, `labctl/`): a local web console that runs
  every lab script, drives lab VMs on libvirt, VirtualBox, VMware and raw QEMU,
  and reads results back with tables, charts and run comparison. Listens on
  `127.0.0.1:8765` with a per start token. With no `VMS=` in `lab/lab.conf` it
  lists the host's libvirt VMs. See `docs/labctl.md`.
- Published lab data: 12 more datasets from the gateway VM under
  `lab/vm_datasets/`, and a per-phase packet capture of the 19 Dec 2026 live
  benchmark (both backends, 40 files) as assets of the GitHub release
  `lab-datasets-20261219`. `scripts/split_benchmark_pcap.py` cuts a session
  capture into per-phase files.

### Changed

- A retrain that reuses a cached hyperparameter scores at most
  `FLOD_LOSO_MAX_FOLDS` held out sessions (default 100, 0 for all) instead of
  every session, in `train.py` and `train_second_model.py`. The sample is
  proportional per label and chosen by a hash of each session's start time, so
  it stays stable as captures are added. `scripts/train.sh --max-folds` and a
  field on the Train playbook set it.
- The promotion gate widens its floor and tolerance by
  `FLOD_GATE_SAMPLE_MARGIN` (default 0.04) for a candidate scored on a
  sample, and the model metadata records `sampled_folds`.
- `.gitignore` tracks every CSV and pcap under `lab/`. `lab/raw/` and
  `lab/lab.conf` stay ignored.

### Fixed

- The victim's HTTP fixture responder (`lab/campaign/http_response.sh`) now
  reads the request before answering, so closing the connection no longer
  resets it and truncates the response.

## 1.12.0, 2026-12-20

### Added

- Model lifecycle for all three models (`stage2/model_registry.py`): saves are
  atomic, the previous model is kept as `<model>.prev`, a `.meta.json` records
  how each model was trained, and `rollback()` restores the previous one.
- Promotion gate. The RandomForest and the second model are promoted only when
  their session held out accuracy clears `FLOD_GATE_FLOOR` (0.90) and stays
  within `FLOD_GATE_TOLERANCE` (0.02) of the deployed model. The Isolation
  Forest is gated on `FLOD_GATE_BENIGN_CAP` (0.05) and
  `FLOD_GATE_OUTLIER_TOLERANCE` (0.10). A fresh install always accepts its
  first model. `FLOD_SKIP_GATE=1` bypasses the gate.
- Retrain trigger: the retrain service runs `stage2/retrain_check.py` first and
  skips unless the training CSV holds `FLOD_RETRAIN_MIN_NEW_ROWS` (500) new
  rows.
- Training merge ledger (`<training csv>.ledger.json`) with merge warnings for
  a changed tuning tag, a sigma floor regime shift and a class under
  `FLOD_MIN_CLASS_SHARE` (0.15).
- Tuning tag: `scripts/calibrate.py` writes `FLOD_TUNING_TAG` into
  `tuning.env`, and `install.sh` and `update.sh` accept `--tuning-tag`.
- Auto Label page: a "Label a time range" panel
  (`POST /api/auto-label/stage-range`) and merge warnings under the buttons.

### Fixed

- A rejected retrain candidate no longer leaves its swept hyperparameter in
  the cache for the next run to reuse.
- The three training scripts line-buffer their output, so per-candidate
  sweep results show up in a redirected log as they finish. Before, a sweep
  of several hours could show nothing past its banner.

## 1.11.0, 2026-12-16

### Added

- Retrain hyperparameter caching: `train.py`, `train_isolation_forest.py`,
  and `train_second_model.py` now cache their swept max_depth/contamination/
  max_leaf_nodes choice in `<model_path>.hyperparams.json` and reuse it on
  later unattended runs instead of resweeping from scratch every cycle.
  `FLOD_FORCE_RESWEEP=1` forces a fresh sweep. Closes the retrain timer's
  unbounded cost growth as the training set grows.
- Unprotected control run for the live benchmark: `CAPTURE_MODES="off ..."`
  stops Stage 1 and Stage 2, empties both ipsets and keeps the gateway
  forwarding, then runs the same phases, so the effect of an attack on a victim
  with no defence can be compared with each protected run.
- `scripts/benchmark_host_sampler.sh` records CPU, load, memory, network and
  TCP, UDP, ICMP and IP counters on the gateway, victims and generators in
  every run, and `scripts/benchmark_client_probe.sh` records request success,
  latency and goodput as a client sees them.
- `scripts/analyze_victim_metrics.py` reports those figures per phase and
  compares the unprotected run with each protected one.
- `traffic-gen/victim/victim_tc_cap.start`, a permanent, SSH-exempted
  bandwidth cap on the victim fixture's own NIC (installed as an OpenRC
  boot script), simulating a realistic uplink instead of the lab's
  virtio-speed link; paired with a host-side vCPU cap on the victim VM.
- V11, dual time scale adaptive baseline: a second Welford accumulator
  per target (`--slow-welford-max-n`) updates every window unconditionally,
  including while the fast one is frozen. A sustained narrow gap between
  the two (`--drift-gap-tolerance`, `--drift-confirm-windows`) now accepts
  a frozen baseline as drift sooner than the existing freeze-escape
  cap alone would. The fast accumulator's own recency cap
  (`--welford-max-n`) is now an operator flag too, matching the slow one
  rather than staying a compiled-in constant. Validated on the gateway VM
  against `traffic-gen/scenarios/poison_ramp`: an attack-magnitude ramp
  stayed frozen for the whole run, while a separate, much smaller
  deviation converged and was accepted as drift. See `docs/detection.md`.

### Fixed

- The live benchmark's attacker now uses `traffic-gen/scenarios/
  concentrated_flood` (a SYN flood against the real listening port)
  instead of a pure UDP flood: the UDP flood never elicited a response
  from the victim, so it only ever saturated the victim's capped
  ingress bucket and never competed with the victim's own outbound
  content on the capped egress bucket. See `docs/lessons-learned.md`
  for the full story. With this fix, a full `off/kernel/pcap` run
  showed the unprotected victim's availability fall from 100% to 0.0%
  in every attack phase, while both protected backends held 100%
  availability throughout the same attacks.
- `--rate-mean-cap` was a single flat ceiling (10000.0 pps) applied the
  same way to every target regardless of its own traffic scale. Replaced
  with `--rate-mean-cap-ratio` (default 5.0x) scaled off each target's own
  peacetime reference, mirroring how `--rate-sigma-ceiling-ratio` already
  scales the sigma ceiling, plus `--rate-mean-cap-floor` (the old flat
  value) used before a target has a peacetime reference yet.

## 1.10.0, 2026-12-14

### Added

- `FLOD_MAX_DEPTHS`, `FLOD_MAX_LEAF_NODES`, `FLOD_CONTAMINATIONS`: an
  environment variable on each of `train.py`, `train_second_model.py`, and
  `train_isolation_forest.py` that shortens or replaces the full
  hyperparameter sweep with a chosen list, or a single value to skip the
  sweep and fit directly. Prompted interactively on a real terminal when
  unset; an unattended run (the retrain timer) is unaffected and keeps the
  full default sweep.
- CIC-DDoS2019 zero-shot replay now covers all three portable models and
  both directions. Attack recall: RandomForest 100.0%, GradientBoosting
  100.0%, Isolation Forest 30.5%. False positive rate, on a separate replay
  of CIC-DDoS2019's own benign traffic, the external measurement this
  project did not have before: 0.6%, 1.4%, 0.5% respectively.

### Fixed

- The portable feature set's `rate_ratio` had no floor on its denominator,
  and `rate_z`'s own floor shrank to nothing exactly when a target's own
  baseline mean rate (`mean_r`) was itself near zero, true for 18.5% of
  rows in the training set across all three labels, not just DDoS. This
  produced `rate_ratio` values up to 11 million on otherwise ordinary rows
  regardless of label, and the Isolation Forest isolates extreme values
  fastest by design, so it was spending its contamination budget on these
  artifacts in place of DDoS rows. Fixed with `FLOD_RATE_FLOOR_PPS`
  (default 1.0 pps) in `stage2/portable_features.py`.

## 1.9.0, 2026-12-14

### Added

- Portable feature set (`FLOD_FEATURE_SET=portable`): baseline-relative
  features (`rate_z`, `rate_ratio`, `entropy_z`, plus the existing
  scale-free ratios) instead of raw rate and entropy, so a model trained on
  one network's traffic scale generalizes to a network with a different
  one. Trained for both the RandomForest and GradientBoosting models, with
  live inference support in `ipc_receiver.py`.
- Permutation importance check (`stage2/permutation_check.py`), stratified
  by session row count, to verify a feature's measured importance is not an
  artifact of session length.
- `train.py`'s LOSO sweep now runs its folds concurrently instead of one at
  a time.
- New lab campaign generators: structural-signal scenarios and a randomized
  source pool, occasional UDP traffic for realistic `proto_ratio`, scenarios
  that decouple rate from structure (`wide_crowd_surge`, `slowloris`), and
  `run_campaign.sh` split per label with balanced session counts.
- Live benchmark: packet latency through the gateway. A probe on a generator
  host sends ICMP echoes to a target behind the gateway for the whole run, and
  the report gives round trip time (mean, p50, p95, p99, maximum), jitter and
  loss per phase and in the backend comparison (`LATENCY_PROBE_TARGET`).
- Live benchmark: a gateway limit ladder (`LIMIT_STEPS_PPS`). Rising packet
  rates with small and large payloads find the peak packets per second and
  Mbit/s and the highest loss-free step per backend. The loss-free thresholds
  are `--zero-loss-capture-pct` and `--zero-loss-probe-pct`. The ladder
  generator is `scripts/benchmark_limit_flood.sh`.
- Egress bandwidth in the backend comparison.
- `scripts/present.py`: a terminal presentation of the pipeline, one stage per
  section with a title, a description and numbered steps, optionally running
  read only demo commands. Content is in `docs/presentation/stages.json`.
- CIC-DDoS2019 zero-shot replay (`lab/cic_replay/`): the portable
  RandomForest and GradientBoosting models, trained only on this project's
  own lab traffic, scored against a public dataset and network they never
  saw during training, ~99.4% and ~99.5% attack recall.

### Fixed

- The rate sigma ceiling ratio defaulted below the floor ratio.
- `auto_label.py` read the production training CSV without a bound.
- The permutation check's session holdout was not stratified by row count.
- A fragile `nc` listener replaced with busybox `nc -lk` mode; the remote
  training CSV is cleared between runs; `slowloris` retries on failure.
- `fingerprint_chaos` now toggles the TCP timestamp option, not only window
  size, widening its reachable fingerprint bucket range.
- The DDoS generator's concurrency is capped, and TTL is randomized in every
  scenario, not just two of them.

## 1.8.2, 2026-09-29

### Fixed

- `train.py`/`train_second_model.py`/`train_isolation_forest.py`'s Flash
  Crowd warm-up filter was rate based (`ewma_rate < 100`), which correctly
  strips a generator's own startup transient on every capture where Flash
  Crowd is meant to run fast, but silently gutted an entire deliberately
  slow-paced Flash Crowd class down to 4% of its real row count on a
  capture built to test rate-band overlap with Normal traffic. Changed to
  duration based (`FLOD_FLASHCROWD_WARMUP_SECONDS`, default 15s, an
  environment variable, not a hardcoded value): the first N seconds of a
  session are warm-up regardless of the session's own target rate, so a
  session paced slow throughout is no longer mistaken for the generator
  never leaving warm-up. The filter now also prints how many rows it drops,
  matching the idle-DDoS filter beside it.
- `train_isolation_forest.py` fit on the full pooled dataset regardless of
  class balance. `IsolationForest`'s anomaly scoring depends on whatever it
  should flag as anomalous being sparse in the space it fits on; on a
  capture where DDoS rows outnumbered the combined benign classes, DDoS
  stopped looking sparse and every contamination candidate under the
  benign outlier cap showed negative separation, DDoS scoring less
  anomalous than ordinary traffic. DDoS is now capped at the smaller
  benign class's own row count before the contamination sweep runs, the
  same principle `scripts/trim_ddos_class.py` already applies to the
  training CSV itself.
- The cosmetic sklearn/joblib warning about config propagation
  (`sklearn.utils.parallel.delayed` should be used with
  `sklearn.utils.parallel.Parallel`) was only suppressed in the training
  scripts' own process; joblib's `loky` backend runs each parallel worker
  as a separate interpreter that never sees an in-memory
  `warnings.filterwarnings()` call, only environment variables it reads at
  its own startup. `PYTHONWARNINGS` is now set for the same rule, reaching
  workers the prior fix couldn't.

## 1.8.1, 2026-09-25

### Fixed

- `install.sh` no longer writes deployment topology (`--victim-subnet`/
  `--victim-ips`/`--exclude-ips`/`--capture-mode` and install-time tuning)
  literally into the generated unit file's `ExecStart`. It now writes
  `/etc/ddos_stage1/deploy.env` (`FLOD_DEPLOY_FLAGS`), read through
  `EnvironmentFile` the same way `scripts/calibrate.py`'s `tuning.env`
  already is. A wrong value is now a one-line file edit, not a systemd
  unit hand-patch. `--interface`/`--egress-interface` stay in `ExecStart`,
  read directly by `stage2/config.py`'s `get_sniffer_interfaces()`.
  Found after a stray `install.sh` invocation (a unit test's own
  placeholder arguments, run for real against a live gateway) silently
  pointed detection at a nonexistent subnet until a later restart
  surfaced it.

## 1.8.0, 2026-09-25

### Added

- Playbooks: an operator-defined layer on top of the four automatic
  enforcement tiers. A trigger (a tier being reached, a run of consecutive
  attack-classified windows, or several protected hosts under attack at
  once) starts a linear sequence of stages: escalate a target, fire an
  external alert, or generate an incident report the moment it fires.
  Defined through a form builder or a JSON/YAML document that round trip
  to the same stored definition. See `docs/playbooks.md`.
- Incident reports gain a stage-by-stage timeline, a per-source breakdown
  within a single incident, and system performance for the incident's own
  time range (throughput, drops, CPU, memory, context switches, the
  latency breakdown, and time to first verdict and first block).
- Two new alert channels: Telegram (bot token plus chat ID) and a generic
  outgoing webhook (a URL plus optional extra headers), alongside the
  existing Discord and email channels.
- The whole web interface redesigned: three selectable design families, a
  new icon, and motion where it helps read the gateway's state, across
  every page under `stage2/static/`.
- `scripts/trim_ddos_class.py` and a matching "Trim DDoS to cap" button on
  the Auto Label page cap the training set's DDoS class at the size of the
  smaller of Normal and Flash Crowd after a merge, dropping whole capture
  sessions rather than individual rows so session-boundary detection stays
  intact.
- `install.sh` gained `--egress-interface`, matching the flag `run.sh`
  already had; a fresh install can now configure egress measurement
  without a manual edit to the generated systemd unit.

### Fixed

- A playbook notify stage's `channel` field was recorded but never
  actually restricted delivery; every enabled alert channel fired
  regardless of what was configured. `dispatch_alert()` now takes a real
  channel argument, and both the API and the dashboard enforce the closed
  set of channel names.
- The dashboard's live rate and entropy charts snapped to a new shape on
  every poll instead of flowing; replaced with a `requestAnimationFrame`
  interpolation engine that always animates from whatever is on screen
  toward the latest polled values.
- A training-set merge from the confidence-gated auto-label queue had left
  the DDoS class at 2.25x the Normal class's own row count, which
  regressed live Flash Crowd detection (false positive rate up to 40.5% on
  one capture backend, Stage 2 handoff latency into the tens of seconds).
  Root-caused to the class imbalance, not a boundary problem; fixed by
  trimming DDoS to the class balance tool above and retraining all three
  models. Confirmed via a live dual-backend rerun: false positive rate
  down to 0.5%/1.3%, latency down to double digit milliseconds, backend
  agreement on DDoS verdicts up from 14 of 17 phases to 17 of 17.

## 1.7.0, 2026-09-25

### Added

- The rate sigma floor now scales against each target's own mean
  (`--rate-sigma-floor-ratio`), mirroring the existing ceiling ratio and
  backstopped by the absolute floor for a target still near zero during
  warm-up. A single global floor could not fit protected hosts spanning a
  wide range of mean rates without either leaving a quiet host
  insensitive or flagging a busy one continuously. A startup check now
  warns if the floor ratio is not kept below the ceiling ratio.

## 1.6.1, 2026-09-20

### Added

- Stage 2 logs a `Latency: summary` line every 30 seconds
  (`LATENCY_LOG_INTERVAL_SECS`, 0 turns it off) with the count, mean, p95, and
  maximum for four figures per window: handoff from the sensor, inference,
  the enforcement call, and window close to rule applied.
- `scripts/benchmark_live.sh` runs the seven phase set against each capture
  backend in `CAPTURE_MODES` (kernel, then libpcap, by default) in one
  session. It switches the sensor's backend through `tuning.env`, gives each
  run its own baseline file, empties both ipsets and restarts Stage 2 before
  each run, times the downtime of each switch, then restores the original
  configuration and times the rollback. An exit trap performs the same
  rollback if the script is interrupted.
- The benchmark sampler records context switches per service and system wide,
  system wide CPU including softirq, and interface packet, byte, drop, and
  error counters. A script on the gateway (`benchmark_mode_switch.sh`) also
  snapshots the ddos iptables drop counters at every phase boundary.
- `scripts/analyze_live_benchmark.py` reports per phase throughput, drops,
  CPU, context switches, latency, time from attack to first detection and
  first block, and detection consistency, then compares the backends
  side by side, including whether they agree on each phase. Given a
  session directory it also writes `results.json`. It still reads a single
  run directory in the older format.
- `docs/benchmark-backends.md` describes the backend comparison, and
  `docs/roadmap.md` gains V14, kernel space inference and enforcement, with a
  user space Random Forest fallback if the in-kernel program fails.

- The live benchmark varies its traffic. Normal, Flash Crowd and the attack
  each take named variants (`NORMAL_VARIANTS`, `FLASHCROWD_VARIANTS`,
  `ATTACK_VARIANTS`) that rotate every time the class starts, offset by the run
  number. With `ATTACK_SWEEP_SECS` set, every attack type also runs alone and
  then with Normal traffic after the seven phases, with traffic stopped, both
  ipsets emptied and Stage 2 restarted before each type. The report shows which
  variant every phase ran and compares the backends on each attack type.
- The benchmark checks the attacker's source address count against a
  configured range (30 to 40 by default) and records it, and reports for each
  phase which signal flagged the anomaly windows (rate, entropy, or both) with
  the mean entropy and dominant source share.

- The live benchmark can run `scripts/calibrate.py` during each run's warm-up
  stage (`CALIBRATE=measure` or `apply`, off by default). It measures only,
  and with `apply` the derived sigma floors are added to the sensor's tuning
  line by the gateway script, which restarts the sensor under timing and waits
  for the baseline again, so the capture mode and baseline path the run
  depends on are kept. The warm-up stage is now its own phase (`warmup`), so
  the `normal` phase holds only steady state. The report shows each run's
  calibration and compares the floors between backends.

- `scripts/label_from_benchmark.py` labels captured windows from the traffic a
  benchmark recorded for each phase, for training on shapes the training set lacks
  (the concentrated Flash Crowd read as DDoS in both backend sessions).
- Stage 2 records how long it spends handling each window (`busy` in the latency
  summary) and logs a warning for any window that takes a second or more, listing
  the time spent in inference, the database write, the flow snapshot and
  enforcement.
- The live benchmark refuses to start while another driver holds its lock or a
  benchmark sampler is running on the gateway, and each switch deletes the run's
  baseline file so a run always warms up from scratch. Two drivers started three
  minutes apart ran the same phases against one gateway and spoiled each other's
  results.
- The live benchmark stops every generator before a session and refuses to start
  while the ingress interface carries more than `IDLE_INGRESS_MAX_PPS` packets a
  second (300 by default). A generator left running by an interrupted session sent
  5,000 to 6,800 packets a second through one run's warm-up and calibration, and
  the sensor learned it as Normal.

### Fixed

- Stage 2 no longer waits on a capture file's lock in its receive loop.
  `auto_label.py` held that lock through a whole read, score and rewrite pass and
  scored one row at a time, so windows queued behind it and handoff reached tens of
  seconds. The job now locks only to read and to swap in the result with any rows
  appended meanwhile, and scores in batches (2.0 s for 50,000 rows, about 18
  minutes before on the gateway). Rows waiting for the lock are held in a bounded
  buffer. A row with the wrong number of columns is dropped and a row with a
  non-finite value stays out of the models.
- Enforcement used every flow in the sensor's snapshot, whatever host it targeted
  and however old the snapshot was. It now keeps only flows to the window's host
  and ignores a snapshot older than 30 seconds.
- The benchmark refuses to start when the gateway's egress interface has no IPv4
  address, and the report warns about any phase where more than 20% of the
  sample intervals had incoming traffic and no egress traffic. A gateway whose
  egress interface had dropped out would otherwise have every phase measure that
  failure (found on 2026-09-19).
- `scripts/analyze_live_benchmark.py` mixed the two libpcap capture threads. With
  an egress interface the sensor logs a `Capture: status` line per interface and
  the lines interleave, so the cumulative counters were read as one series and a
  phase's captured packet count came out wrong. The status lines are now kept
  apart by interface. A cumulative total taken across a gap in the status lines
  (libpcap logs only when a packet arrives) is no longer credited to the wrong
  phase, and the detection agreement table now shows enforcement actions
  beside DDoS verdicts, since the block and rate limit tiers do most of the
  mitigating. Found while checking the first backend comparison session against
  its raw files.
- Model files are loaded through `storage.load_trusted_model`, which refuses a
  symlink, and a file or directory that another account could have written
  (root owned with no group or other write bit under a root run service, owned
  by the operator with no world write bit otherwise), checked on the open
  descriptor. `joblib.load` unpickles, so this closes a code execution path for
  a replaced model. A refused model leaves Stage 2 in its passive mode.
- `install.sh` and `update.sh` validate the values they write into root run
  systemd units: the `--training-csv` path (safe characters only), and in
  `install.sh` the interface, address lists and tuning numbers, after the flags
  and after the prompts.
- The benchmark script checks the tuning path itself (directory ownership and
  mode, no symlinks among the files it replaces), and the driver refuses a
  config file owned by another account or writable by everyone.
- The benchmark scripts now validate every config value that reaches a command
  line on the gateway, delete only `flod_benchmark_*.json` files in one named
  directory instead of expanding a glob, keep their script and output files in
  a root only directory instead of `/tmp`, and refuse to write through a
  symlink. Raised by an independent security review. A wait deadline that lost
  precision, which could let a missing log line hold the script for hours, was
  also fixed.

### Changed

- `train.py` picks the tree depth that clears the auto-labeling confidence
  threshold most often among the depths that tie on accuracy, so the gate is no
  longer close to arbitrary (depth 6 on the current training set, where depth 3 was
  chosen before).
- Documentation describes results as coming from the simulated lab
  environment throughout.

## 1.6.0, 2026-09-18

### Added

- The Auto Label review page now pages through the staged rows, 500 at
  a time, with Previous and Next buttons and a "Rows 1 to 500 of N"
  line. `/api/auto-label/review` takes `offset` and `limit` (limit
  capped at 500, a negative offset is refused). Previously only the
  first 500 rows of a larger queue could be seen.

### Fixed

- `scripts/analyze_live_benchmark.py` read the kernel backend's
  `Kernel: status` ingress and egress as running totals and reported the
  difference between two samples, which produced negative packet counts.
  Stage 1 resets those counters after every status line, so each one is
  that interval's own count. The kernel backend now sums the samples
  inside a phase, and the pcap backend, whose line is cumulative, keeps
  the difference. Checked against an independent sum of the raw log.

### Documentation

- `docs/benchmark-live-v1.3.0.md` and the benchmark report no longer call the
  Isolation Forest labeling nearly every live window `Anomalous` correct
  operation. Most of it comes from the training set and the deployed sensor
  running different sigma floors, which changes two of the Isolation Forest's
  inputs. Scored against 3,000 gateway rows it flagged 100% as they stand and
  27.3% (Normal) and 0.0% (Flash Crowd) with just those two columns swapped.
- New sections in `docs/training.md`: capturing under the tuning you deploy,
  how tree depth sets what the auto-label confidence gate means, and where
  Merge writes (the same file the retrain timer trains on, and `update.sh`
  drops it when `--training-csv` is not passed).
- `docs/benchmark-live-v1.3.0.md` records the 2026-09-18 reruns and why they
  cannot be compared for escalation.
- `docs/roadmap.md`: V7 and V8, both shipped, moved from Planned to Completed.
  New Known Gaps for the tuning mismatch, the depth and confidence gate, and
  benchmark hygiene. A dashboard visual redesign is now listed as planned.
- `docs/lessons-learned.md` gains four entries, `docs/testing.md` has the
  current test counts (75 Rust, 315 Python), and `README.md` describes the
  capture and review loop.
- `SECURITY.md` lists 1.5.x and later as the supported line. `CONTRIBUTING.md`
  documents the version and release title conventions.

## 1.5.0, 2026-09-18

### Added

- Confidence gated automatic labeling now has a real path to new DDoS
  training examples. A window the RandomForest already confidently
  calls DDoS is captured to a new `stage2/ddos_capture.csv`, and
  `auto_label.py` re-scores it exactly like the other two capture
  files, same dual-model agreement, same confidence threshold, same
  freshness check. Previously the pipeline only ever grew the Normal
  and Flash Crowd share of the training set.

## 1.4.1, 2026-09-18

### Fixed

- `train.py`'s `max_depth` sweep and `train_second_model.py`'s
  `max_leaf_nodes` sweep both picked whichever candidate scored the
  strict-highest LOSO accuracy, with no penalty for complexity, the
  same failure shape already fixed once for the entropy floor and again
  for the Isolation Forest's `contamination` sweep. Both now select the
  simplest candidate within a new `ACCURACY_TOLERANCE` (0.005) of the
  best accuracy actually seen, so a fraction of a point of difference,
  often noise from a small held-out session, no longer selects a
  needlessly complex model.

## 1.4.0, 2026-09-18

### Added

- A dashboard page for reviewing `auto_label.py`'s staged output:
  timestamped alerts for each completed run with rows to review (a
  matching badge on every page's sidebar), a table of the staged rows,
  and Merge or Discard buttons, so reviewing and resolving a run no
  longer needs the terminal. Merge appends into `TRAINING_CSV_PATH`, a
  new environment variable `install.sh`/`update.sh`'s existing
  `--training-csv` flag also sets on the running service; Discard clears
  the staged file without merging. Both act on the whole queue at once,
  the same file every pending alert points at. Confirmed with a
  merge in the simulated lab environment: 9,538 staged rows appended into the
  training CSV from the dashboard.
- `scripts/benchmark_live.sh` now records system health alongside
  detection outcomes: a new `scripts/benchmark_system_sampler.sh` polls
  both services' CPU time and memory on the gateway for the whole
  session, and `analyze_live_benchmark.py` reports packet
  throughput and drop counts per phase, parsed from the capture
  backend's own existing periodic log line, no new instrumentation
  needed there.

## 1.3.0, 2026-09-18

### Added

- Confidence gated automatic labeling: `stage2/auto_label.py`, run
  periodically by `ddos-stage2-auto-label.timer`, auto-labels a captured
  window into `stage2/auto_labeled_capture.csv` only when the RandomForest
  and a newly introduced second model (`stage2/train_second_model.py`, a
  `HistGradientBoostingClassifier`) agree on the class, are both confident,
  and were both trained after the row was captured. Covers both
  `anomalous_capture.csv` (Isolation Forest flagged windows) and the new
  `pretraining_capture.csv` (windows captured before any RandomForest
  existed on a deployment). Staged rows still require an operator to merge
  them into `training.csv`, never automatic.
- `ddos-stage2-retrain.timer`, an opt-in periodic job (`--training-csv` on
  `install.sh`/`update.sh`, no default) that retrains all three models,
  the RandomForest, the Isolation Forest, and the second model, together.
  The RF and second model retrain so the freshness safeguard above does
  not become a permanent block once a model stops changing; the
  Isolation Forest retrains so its contamination boundary does not go
  stale against live traffic, found in the simulated lab environment scoring
  benign generated traffic as `Anomalous` on effectively every window.
- `is_row_degenerate()`, refusing to auto-label a zero-traffic window
  (every one of `entropy`, `proto_ratio`, `dominant_ip_ratio`,
  `source_port_entropy`, `ttl_variance`, and `fingerprint_diversity`
  reading exactly `0.0`) regardless of model agreement or confidence.
  Found in a simulated lab run: this pattern occurs across all three labels in
  the training set, so agreement on it reflects a shared blind spot.
- `--auto-label-interval` and `--retrain-interval` flags on
  `install.sh`/`update.sh`, both operator configurable.
- `scripts/benchmark_live.sh` extended from four phases to the full seven:
  Normal, Flash Crowd, Attacker, then every pairwise mix, then all three
  together, redesigned around one start/stop command pair per traffic
  type so a generator already running into a mixed phase stays running.
  Confirmed end to end in the simulated lab environment against a freshly
  calibrated, freshly retrained deployment: 0% of Flash Crowd traffic escalated to
  DDoS, 100% escalation once all three traffic types combined.

### Security

- File locking (`fcntl.flock`) between `ipc_receiver.py`'s live appends
  and `auto_label.py`'s periodic rewrites of the same capture files,
  closing a race that could silently drop a written row.
- Both capture files bounded, by row count (`AUTO_LABEL_MAX_QUEUE_ROWS`)
  and by file size (`PRETRAINING_MAX_BYTES`), so an unbounded deployment
  cannot grow either file without limit.
- `ddos-stage2-auto-label.timer` and `ddos-stage2-retrain.timer` both run
  at low priority (`Nice=10`, `CPUWeight=20`, `IOSchedulingClass=idle`),
  so neither can contend with live enforcement during a flood.
- `uninstall.sh` now stops, disables, and removes both new timers and
  their oneshot services.

## 1.2.0, 2026-08-30

### Added

- Three evasion-resistant features: source port entropy, TTL variance, and
  TCP SYN fingerprint diversity, computed from per-window histograms keyed
  by the field value rather than by source address, so a randomized source
  flood cannot fill them the way it fills `SOURCES`. Close the detection
  blind spot on randomized source spoofing, though safe enforcement
  against a spoofed flood remains open.
- A second model, an Isolation Forest, trained unsupervised on the same
  feature set and running alongside the RandomForest on every window.
  Surfaces a new `Anomalous` classification state for traffic unlike
  anything either model has learned; does not drive enforcement on its
  own.
- `--exclude-ips`, excluding specific addresses from monitoring without
  removing them from a protected subnet.
- `--max-baseline-freeze-windows` (default 400), bounding how long a
  target's rate baseline may stay frozen under sustained legitimate
  traffic growth before the current traffic is accepted as the new
  baseline.
- `anomalous_capture.csv`, appended to whenever the Isolation Forest
  flags a window, for human review; never fed back into training
  automatically.
- `scripts/benchmark_fixed_threshold.py`, comparing both trained models
  against a fixed rate threshold under Leave-One-Session-Out
  evaluation, with training time, prediction latency, and system
  resource measurements alongside the detection numbers.
- `scripts/train.sh`, an interactive selector for training one or both
  models against a chosen CSV.
- `scripts/build-stage1.sh`, building Stage 1 and its eBPF backend as the
  invoking user rather than as root.
- `docs/explainer.md`, `docs/lessons-learned.md`, `docs/benchmark-results.md`,
  and dashboard and architecture screenshots throughout the README
  and docs.

### Fixed

- Sustained legitimate traffic growth could freeze a target's rate
  baseline permanently: once traffic crossed a boundary learned from an
  earlier, lower-rate baseline, every subsequent window flagged too,
  keeping cooldown re-armed and the baseline from ever catching up.
  `--max-baseline-freeze-windows` bounds it; a second, corrective fix was
  needed after the first version compiled and passed its own tests but
  changed nothing in practice, because a separate outlier check was
  independently rejecting the same sample the freeze escape had just
  forced through.
- `--train-csv` wrote warm-up windows with unclamped `sigma_r`/`sigma_h`
  into the training CSV, with no column distinguishing them from
  converged, post-warm-up rows.
- A warm-up enforcement bypass: the fix gating classifier calls on
  warm-up traffic also gated the deterministic safety-override
  enforcement rules on the same check, leaving a freshly restarted or
  newly added target completely unenforced for its first ~200 windows.
  `apply_safety_overrides()` no longer takes a warm-up parameter at all.
- Stage 2 ran as root directly out of the checkout: code, virtual
  environment, trained models, configuration, and database all in a
  directory the account that ran `git clone` could still write to. Now
  runs from a root-owned install at `/opt/flod/stage2`, with state in
  `/var/lib/flod`, migrated automatically from an existing checkout
  rooted install on upgrade.
- Stage 1 and its eBPF backend were built as root during install and
  update, so `cargo build`'s build scripts and proc macros ran with root
  privileges against a checkout a lower-privileged account could still
  write to. Now built as the invoking user, root only installs the
  result.
- Symlinks in the Stage 2 code-copy loop were followed during install
  and update, auto-trusting checkout-owned model files into the runtime
  state directory a compromised or careless checkout could have planted.
  Now rejected.
- File ownership left over in the checkout from a previous root-owned
  build was not reclaimed before building as the invoking user, which
  could leave root-owned build artifacts a later non-root build could
  not clean up.
- A cosmetic sklearn/joblib warning during training and benchmark runs,
  from `n_jobs=-1` fits triggering a config-propagation check that does
  not apply since nothing in these scripts touches sklearn's global
  configuration.

### Changed

- The training dataset was recaptured with jittered generator timing
  (randomised inter-request and inter-packet delays, varying active
  source counts, no unpaced flood mode) after the original capture's
  mechanically regular timing was found to collapse `sigma_r` to its
  configured floor for an entire session regardless of the traffic
  volume, teaching the model "this traffic is mechanically regular"
  rather than the intended class signature.
- A ramp-gap mislabeling pitfall in automated capture orchestration was
  found and fixed in the corrected training set: a script that starts
  traffic and only sets the new label after a ramp period lets real
  traffic land in the CSV still stamped with the previous phase's label
  for a few seconds at every transition. Documented in
  `docs/training.md`'s Clean Rule as a concrete failure mode to check
  for, not just a theoretical one.

## 1.1.1, 2026-08-25

### Fixed

- The `0.0.0.0` sentinel Stage 1 writes for a window with no attributable
  dominant source was being logged into `logs.src_ip` as if it were a real
  address. It could account for a large share of an incident log's "sources"
  during idle or low-traffic periods. Stage 2 now skips the incident-log
  write entirely for a window with no attributable source, instead of
  logging a placeholder.
- The PDF incident report rendered in landscape with an unpainted page
  margin, which made every report look like a screenshot pasted onto a
  blank sheet. Switched to portrait and gave the page an explicit
  background matching the report's own theme.

## 1.1.0, 2026-08-23

### Changed

- PDF incident report generation moved to server side rendering.
  `report_data.py` and `report_pdf.py` build the report from the database
  and render it with WeasyPrint, replacing the client supplied chart data
  the dashboard used to hand the server for the same purpose.

The version strings in `stage1/Cargo.toml`, `stage1-common/Cargo.toml`,
`stage1-ebpf/Cargo.toml`, and `stage2/config.py` were not updated in the
commit this tag points to, and still read `1.0.2` there. Corrected as part
of the 1.1.1 bump; noted here since this entry is otherwise the only public
record that 1.1.0 exists.
