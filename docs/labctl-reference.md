# Lab Control reference

One row for every card in Lab Control. The wiki page *Lab Control reference* adds the
command line, the parameters and how each script works. This file is written by
`scripts/make_labctl_reference.py`.

## Capture

| Card | Script | What it does |
|-|-|-|
| Run the full capture campaign | `lab/run_campaign.sh` | Captures Normal, Flash Crowd and DDoS sessions across the lab VMs (about two hours). |
| Capture TTL diverse Normal and Flash Crowd sessions | `lab/run_ttl_campaign.sh` | Captures six Normal and six Flash Crowd sessions whose sources each have their own TTL (about 90 minutes). |
| Capture randomised source spoofing attacks | `lab/run_spoof_campaign.sh` | Captures twelve DDoS sessions that forge a new source address per packet, six with one TTL and window and six with a different TTL and window per worker (about 90 minutes). |
| Capture Normal sessions that gain a Flash Crowd | `lab/run_mixed_campaign.sh` | Captures eight sessions of Normal traffic with a Flash Crowd added on top, the traffic of the benchmark's Normal plus Flash Crowd phase (about 80 minutes). |
| Capture TTL diverse Normal sessions that gain a Flash Crowd | `lab/run_ttl_mixed_campaign.sh` | Captures eight sessions of Normal traffic with a Flash Crowd added on top, where every client keeps its own TTL (about 80 minutes). |
| Capture Normal sessions that gain a few extra legitimate clients | `lab/run_probe_mix_campaign.sh` | Captures sessions of light Normal traffic with a handful of extra clients on top, labelled as a surge (about 40 minutes for five sessions). |
| Capture Normal sessions that gain a NAT dense Flash Crowd | `lab/run_nat_mixed_campaign.sh` | Captures six sessions of Normal traffic with a crowd behind two shared addresses added on top (about 50 minutes). |
| Capture connection and flow state sessions | `lab/run_flow_state_campaign.sh` | Captures sessions where many real sources hold connections open, send a slow trickle of new connections or send single UDP packets, plus a Normal set of long lived clients, each on top of Normal traffic (about 70 minutes for twelve sessions). |
| Capture the full V16 dataset on both backends | `lab/run_dataset_campaigns.sh` | Runs every capture campaign in order on the kernel backend, then the four that carry the flow and protocol columns on the libpcap backend, each into its own CSV. A failed campaign is recorded and the run goes on (about 13 hours for the kernel set and 5 for libpcap). |
| Capture the protocol examples | `lab/run_protocol_campaign.sh` | Captures ICMP, UDP, SCTP, GRE and ESP, each as a quiet Normal session, a surge from many sources and a steady high rate flood, every one on top of Normal traffic (about an hour for fifteen sessions). |
| Capture extra DDoS sessions and TTL diverse Flash Crowd sessions | `lab/run_balance_campaign.sh` | Captures eight DDoS sessions of varied shapes and TTL diverse Flash Crowd sessions, to bring the three classes closer in size (about two hours). |
| Rerun the DDoS block only | `lab/rerun_ddos_only.sh` | Capture the DDoS traffic again. |
| Rerun Flash Crowd session 12 | `lab/rerun_fc_session12.sh` | Capture the Flash Crowd session again. |
| Rerun the slowloris session only | `lab/rerun_slowloris_only.sh` | Capture the slow attack session again. |
| Pause campaign | `lab/pause_campaign.sh` | Pause the running campaign after the current session. |
| Resume campaign | `lab/resume_campaign.sh` | Continue a paused campaign, skipping finished sessions. |
| Resume campaign run 2 | `lab/resume_campaign_run2.sh` | Continue an interrupted campaign. |
| Resume campaign run 2 (part b) | `lab/resume_campaign_run2b.sh` | Continue an interrupted campaign, part b. |
| Resume campaign run 2 (part c) | `lab/resume_campaign_run2c.sh` | Continue an interrupted campaign, part c. |
| Replay CIC traffic at the gateway | `lab/cic_replay/run_replay.sh` | Send recorded CIC traffic through the gateway. |
| Slice CIC pcaps into replay chunks | `lab/cic_replay/slice_chunks.sh` | Cut CIC captures into replay pieces. |

## Validate

| Card | Script | What it does |
|-|-|-|
| Validate the model lifecycle | `scripts/validate_model_lifecycle.sh` | Check model saving, gating and rollback. |
| Validate the model checksum check | `scripts/validate_model_integrity.sh` | Check that a changed model file is refused at load. |
| Validate the sensor path and Stage 2 sandbox | `scripts/validate_datapath_integrity.sh` | Needs root. Start labctl with sudo to run this. Stops the sensor for a few seconds. |
| Validate the packet parser | `scripts/validate_parser_hardening.sh` | Check that options, fragments and short headers are read correctly. |
| Validate packet loss handling | `scripts/validate_v12_loss.sh` | Check that real receive drops are reported as loss, that lossy windows skip the entropy check and the baseline, and that the rate is scaled up. |
| Validate source counting under a wide flood | `scripts/validate_v13_sketch.sh` | Check that a flood of forged sources overflows the source table without loss, that entropy matches an exact run, and that the sketch is used only when the table is full. |
| Validate the victim limit | `scripts/validate_victim_limit.sh` | Flood a warmed up target with forged sources and check that a limit is placed on the target, that it drops packets, and that it is released afterwards. |
| Validate each firewall backend | `scripts/validate_firewall_backends.sh` | Run the same forged source flood against each firewall backend, one at a time, and compare how fast each enforces, whether forwarded traffic is cut, and whether anything is left after expiry. |
| Validate capture on two ingress interfaces | `scripts/validate_v15_interfaces.sh` | Start the sensor on both ingress interfaces, send the attacker flood alone, the crowd traffic alone and both together, and check that each interface keeps its own reading and the merged windows read the sum. |
| Validate attack isolation across interfaces | `scripts/validate_v15_isolation.sh` | Warm a baseline on legitimate traffic on both ingress interfaces, then attack one interface while the other carries legitimate traffic, and the reverse. Checks detection recall, false positives, time to first flag, Stage 2 verdicts and client availability (about 35 minutes for the kernel backend, about 60 for both with BACKENDS set). Enforcement is cleared between phases. |
| Validate that idle and trickle periods do not steer the entropy baseline | `scripts/validate_empty_windows.sh` | On the chosen capture backend, four scenarios. Idle after warm-up, a trickle before Normal traffic, an attacker staying under the learning threshold followed by a flood that must still be flagged, and the same sequence with and without the fix to compare false positives and flood detection (about 2 hours for all four). |
| Validate how capture loss relates to rate correction, quarantine and detection | `scripts/validate_loss_correlation.sh` | Run the same flood on the libpcap backend with a shrinking capture buffer, compare the sensor's corrected rate with the NIC's own packet counter, and check that quarantined windows raise no entropy flag and the flood is still flagged and called DDoS at every loss level (about 30 minutes). |
| Replay recorded benchmark packets and compare the verdicts | `scripts/replay_pcap_phases.sh` | Play the packets a recorded benchmark run captured on the gateway back into it, phase by phase and with the recorded timing, then compare the DDoS verdicts and blocks with the recorded run. Only the gateway needs to run. Checks detection and enforcement, not latency or client experience. |
| Validate that a crowd with varied TTLs is not called a DDoS | `scripts/validate_ttl_crowd.sh` | On the chosen capture backend, run Normal traffic, add a Flash Crowd whose clients each keep their own TTL, and replay every crowd window through the deployed model. Passes when at most 2 percent of the windows are called DDoS and the crowd really raised the rate (about 25 minutes for two repeats). |
| Validate that enforcement during a Flash Crowd does not harm legitimate clients | `scripts/validate_flash_crowd_service.sh` | For each crowd type on the chosen capture backend, run the same Flash Crowd once with Stage 2 stopped and once with it enforcing, while two client probes measure request success, latency and throughput. Fails if enforcement costs the clients more than the limits set in the script, or if any probe address is hard blocked (about 70 minutes per backend for the two default crowd types). |
| Validate capture on two egress interfaces | `scripts/validate_v15_egress.sh` | Start the sensor on both egress interfaces, flood the first victim alone, the second victim alone and both together, and check that each interface keeps its own reading. Stage 2 is stopped during the run and its blocks are cleared first. |
| Validate packet counts and loss against the NIC counters | `scripts/validate_v15_counts.sh` | Flood both victims on each capture backend and compare the sensor's per interface packet counts and receive loss with the gateway's own NIC counters, including a run with a small libpcap buffer that forces real drops and a kernel run with blocking on, where the NIC's drop counter holds deliberate drops that must not read as loss. Stage 2 is stopped for the other runs and its blocks are cleared first. |
| Validate the connection and flow state readings | `scripts/validate_v16_flow_state.sh` | On each capture backend, run Normal traffic and then each of four flow shapes (held connections, single UDP packets, a slow trickle of new connections, long lived Normal clients) and check that the connection and flow readings move as expected and that the two backends agree (about 90 minutes for both backends). |
| Validate forged flood detection with one TTL | `scripts/validate_single_ttl_spoof.sh` | Flood a warmed up target with forged sources that all share one TTL and TCP window, on each capture backend, and check that most flagged windows get a DDoS verdict. |
| Validate the training data screens | `scripts/validate_training_data_trust.sh` | Check that a label swapped or copied batch is caught before a merge. |
| Validate the rate mean cap | `scripts/validate_rate_mean_cap.sh` | Check the rate baseline cap. |
| Validate baseline drift handling | `scripts/validate_v11_drift.sh` | Check that the baseline follows traffic changes. |

## Benchmark

| Card | Script | What it does |
|-|-|-|
| Live benchmark (kernel and libpcap backends) | `scripts/benchmark_live.sh` | Drives the seven phase set, the attack sweep and the coverage sweep (every traffic type the capture campaigns generate) against each capture backend and collects the session. Reports each interface that ran above its own normal. |
| Repeated backend comparison on shared floors | `scripts/benchmark_repeat_sessions.sh` | Run the live benchmark several times with the same floors and model files on both backends, alternating which goes first, and report the mean, spread and every session. Leaves out the coverage sweep, attack sweep and path shift unless asked (about 2 hours per session). |
| PDF report of a benchmark | `scripts/make_benchmark_report.py` | Writes benchmark_report.pdf into a finished benchmark folder, with the summary, checks, tables and diagrams. Reads local files only. The same report is written automatically when a benchmark ends. |
| PDF reports of all past benchmarks | `scripts/make_benchmark_report.py` | Writes one PDF for every past benchmark found in the results folders and the saved figures, and a table of what rendered. Existing PDFs are kept unless replace is ticked. Reads local files only. |
| Summarise repeated benchmark sessions | `scripts/summarize_backend_sessions.py` | Mean, spread and every session of the window level figures per backend, from the reports of several sessions. |
| Offline benchmark against a fixed threshold | `scripts/benchmark_fixed_threshold.py` | Compare FLOD with a fixed threshold on saved data. |
| Analyze a live benchmark session | `scripts/analyze_live_benchmark.py` | Summarise a finished live benchmark. |
| Victim, client and host metrics | `scripts/analyze_victim_metrics.py` | Summarise load on the victim and clients. |
| Prepare the lab VMs | `scripts/prepare_benchmark_lab.sh` | Install the boot service that restores the alias addresses, the second crowd link and the listeners, then check every target answers. |
| Split a benchmark capture by phase | `scripts/split_benchmark_pcap.py` | Writes one file per traffic phase from a session capture. |

## Train

| Card | Script | What it does |
|-|-|-|
| Train models | `scripts/train.sh` | Train the detection models from a training set. |
| Fetch the portable starting models | `scripts/fetch_models.sh` | Downloads the latest published portable models, checks their checksums and installs them when none exist. |
| Verify a downloaded model release | `scripts/verify_models.sh` | Checks the signature on SHA256SUMS against the project key, then every file against its checksum. |
| Publish the models as release assets | `scripts/publish_models.sh` | Signs SHA256SUMS with the key in FLOD_SIGNING_KEY and attaches the three portable models, their checksums and the signature to a GitHub release. |
| Calibrate sigma floors from the sensor journal | `scripts/calibrate.py` | Measure sensor thresholds from live traffic. |
| Measure the auto label confidence gate | `scripts/measure_confidence_gate.py` | Share of captured windows that clear the confidence gate. Read only. |
| Measure the Isolation Forest flag rate | `scripts/measure_if_flags.py` | Share of captured windows the installed Isolation Forest flags. Read only. |
| Model statistics of a benchmark session | `scripts/parse_live_model_stats.py` | Window level recall, precision and error rates per phase from a benchmark report. |
| Charts of a benchmark session | `scripts/make_benchmark_charts.py` | Draw the benchmark and live model charts as SVG files. |
| Charts of the model statistics | `scripts/make_model_charts.py` | Draw accuracy, recall, confusion matrices and Isolation Forest rates as SVG files. |
| Label captures from a benchmark session | `scripts/label_from_benchmark.py` | Turn benchmark captures into labelled rows. |
| Leave-one-session-out validation (scaled) | `scripts/loso_scaled_validation.py` | Test the model on sessions it has not seen. |
| Portable Isolation Forest validation | `scripts/loso_isolation_forest_portable.py` | Test the portable outlier model the same way. |
| Scale a training CSV | `scripts/scale_training_data.py` | Rescale a training set. |
| Trim the DDoS class in a CSV | `scripts/trim_ddos_class.py` | Cut the DDoS rows down to a set size. |
| Score a model against a held-out CSV | `scripts/evaluate_against_scaled.py` | Score a model on a held-out set. |
| Generate independent synthetic data | `scripts/generate_independent_synthetic_data.py` | Create practice data. |

## Install

| Card | Script | What it does |
|-|-|-|
| Install FLOD as a service | `scripts/install.sh` | Needs root. Start labctl with sudo to run this. |
| Update an installed FLOD | `scripts/update.sh` | Needs root. Start labctl with sudo to run this. |
| Uninstall FLOD | `scripts/uninstall.sh` | Needs root. Start labctl with sudo to run this. |
| Build the sensor | `scripts/build-stage1.sh` | Compile the sensor. |
| Build the eBPF object | `scripts/build-ebpf.sh` | Compile the kernel program. |
| Write the Lab Control reference | `scripts/make_labctl_reference.py` | Rebuild the page that lists every card, its command line, its parameters and how its script works, and the short table in the docs. |
| Run the project test suites | `scripts/test.sh` | Run every test suite. |
| Run Stage 1 and Stage 2 from the working copy | `scripts/run.sh` | Needs root. Start labctl with sudo to run this. |
| Walk through the FLOD pipeline | `scripts/present.py` | A guided tour of how detection works, about 8 minutes at the default pace. |
