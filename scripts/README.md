# Scripts

Everything an operator or contributor runs from the command line. Each script
opens with a header that lists its steps, options and environment variables;
this page says what each one is for and when to reach for it.

Results quoted anywhere in this project come from the simulated lab
environment: a gateway VM running the sensor and the classifier, a victim VM
behind it, and attacker and crowd VMs in front of it. The scripts that name a
gateway, attacker or crowd host expect that lab, with addresses set in
`lab/lab.conf` or in the script's environment. See `lab/README.md`.

## Contents

- [Install and run](#install-and-run)
- [Build](#build)
- [Models](#models)
- [Training data](#training-data)
- [Live benchmark](#live-benchmark)
- [Benchmark analysis and charts](#benchmark-analysis-and-charts)
- [Offline experiments](#offline-experiments)
- [Validation scripts](#validation-scripts)
- [Lab setup](#lab-setup)
- [Presentation](#presentation)
- [Configuration files](#configuration-files)

## Install and run

| Script | What it does |
|-|-|
| `install.sh` | Installs both stages on a Linux host. Detects the package manager (apt, dnf, yum, apk), builds the sensor, creates the Python environment in `/opt/flod/stage2`, writes the systemd units and the deployment file, and creates the first administrator account. The interface options take one name or a comma list, so a gateway with several ingress interfaces captures all of them. |
| `update.sh` | Updates an existing install to the code in the checkout. Stops both services, rebuilds the sensor and the eBPF object, refreshes the Stage 2 files and the retrain timers, then starts both services again. It refuses to start with too little free disk and puts the previous sensor binary back if the eBPF build fails. It downloads nothing except an optional Rust toolchain update. |
| `uninstall.sh` | Removes both stages: stops and disables the units, removes the binary and the Python environment, detaches XDP and removes the TC qdiscs the sensor added, and optionally removes the build cache. |
| `run.sh` | Runs both stages by hand from a working copy, without installing a service. Prompts for every value with a default, and can run the sensor alone. Used for development and demonstrations. |
| `pin-block-map.sh` | Run by systemd as root after the sensor starts. Pins the sensor's XDP block map where Stage 2 can open it, since the sensor's own account cannot reach the BPF filesystem. |
| `labctl.sh` | Starts the lab dashboard (Lab Control) on the local machine. See `docs/labctl.md`. |

## Build

| Script | What it does |
|-|-|
| `build-stage1.sh` | Builds the sensor and, where possible, its eBPF backend. Deliberately unprivileged: `install.sh` and `update.sh` run it as the account that cloned the repository, so build code never runs as root. |
| `build-ebpf.sh` | Compiles the XDP and TC programs to BPF bytecode on the nightly toolchain, then checks that both programs and every map are in the object before installing it. |
| `lib-toolchain.sh` | Sourced by the build scripts. Finds the installed LLVM and picks a `bpf-linker` that builds against it. It pins no version. |
| `test.sh` | Runs every test suite (sensor, eBPF build check, Stage 2, Lab Control) and reports each separately. A missing toolchain is skipped and not failed. |

## Models

| Script | What it does |
|-|-|
| `train.sh` | Interactive trainer. Asks for a training CSV and which models to train (RandomForest, Isolation Forest, or all), then runs the matching trainer in `stage2/`. On an installed host it needs `sudo`, so the model lands where the running service reads it. |
| `fetch_models.sh` | Installs the published starting models: downloads the newest `models-*` release, checks every file against its checksums and that each model was trained with the portable feature set, and installs them as root. Existing models are kept unless forced. |
| `publish_models.sh` | Attaches the three trained models and their metadata to a `models-*` GitHub release, with checksums signed by the project key. |
| `verify_models.sh` | Checks that a downloaded model release was signed by the project's publishing key, then checks every listed file against its checksum. |
| `models_allowed_signers` | The public key that `verify_models.sh` and `fetch_models.sh` accept. |
| `measure_confidence_gate.py` | Reports what share of a capture CSV clears the auto-labeling confidence gate, per model and for both together. |
| `measure_if_flags.py` | Reports what share of a capture CSV the installed Isolation Forest flags as outliers, per label when the CSV has labels. |
| `make_model_charts.py` | Draws the model statistics charts (accuracy, recall, confusion matrices, Isolation Forest) as SVG files. |

## Training data

| Script | What it does |
|-|-|
| `calibrate.py` | Derives the sensor's sigma floors from its own window log. Reads the per-window debug lines from the journal, keeps the windows the sensor treated as ordinary, and writes the floors to the tuning file the service reads. |
| `trim_ddos_class.py` | Caps the DDoS row count in a training CSV at the smaller of the Normal and Flash Crowd counts, so DDoS never outnumbers either class. |
| `label_from_benchmark.py` | Turns captured windows into labeled training rows, using the traffic classes a live benchmark recorded for each phase as the ground truth. |
| `split_benchmark_pcap.py` | Splits a benchmark session pcap into one gzip file per traffic phase, so each class can be used on its own. |
| `generate_independent_synthetic_data.py` | Writes a synthetic dataset with parameters chosen independently of the lab's measurements. A directional sanity check only; it is not data from any institution. |
| `scale_training_data.py` | Produces a scaled copy of a training CSV that stands in for a larger institution, scaling rate and shifting entropy unevenly. |

## Live benchmark

`benchmark_live.sh` drives a running deployment through a set of traffic phases
and records what the deployed system did. The other scripts here are helpers it
copies to the lab hosts and starts over SSH. They are not meant to be run by hand.

| Script | What it does |
|-|-|
| `benchmark_live.sh` | The live benchmark, run once per capture backend. Sends Normal, Flash Crowd and attack traffic, including every traffic type the capture campaigns generate, and records detections, misclassifications, enforcement actions, latency, per interface readings and system load. Configured by `benchmark_live.env`. |
| `benchmark_mode_switch.sh` | On the gateway: switches the sensor's capture backend for one run and restores the original configuration afterwards, timing each step. |
| `benchmark_system_sampler.sh` | On the gateway: polls CPU time, context switches, memory and interface counters for the FLOD services. |
| `benchmark_host_sampler.sh` | On any lab host: records host performance counters once per interval from `/proc`, so every device can be compared phase by phase. |
| `benchmark_client_probe.sh` | On a client host: requests each victim URL in turn and logs success, connect time, first byte time and speed, so the benchmark reports what a user saw. |
| `benchmark_latency_probe.sh` | On a generator host: sends one ICMP echo at a time to a host behind the gateway and logs the round trip, for packet latency per phase. |
| `benchmark_limit_flood.sh` | On an attacker host: one step of the gateway limit ladder. Sends TCP SYN packets with `hping3` at a chosen rate and payload size across several workers. |

## Benchmark analysis and charts

| Script | What it does |
|-|-|
| `analyze_live_benchmark.py` | Reports on a benchmark session directory: each run's report, then a comparison of the backends. |
| `analyze_victim_metrics.py` | Reports what every device and client saw, phase by phase, and compares the unprotected control run with each protected run. |
| `parse_live_model_stats.py` | Extracts per-phase live model figures (windows scored, DDoS verdicts, Isolation Forest flags, time to first verdict and block) from a session report. |
| `make_benchmark_charts.py` | Draws the benchmark charts used in `docs/benchmark-backends.md` as SVG files. |
| `make_benchmark_report.py` | Writes `benchmark_report.pdf` for a finished benchmark (summary, settings, pass or fail checks, tables and diagrams). The benchmark scripts call it at the end. `--backfill` writes one PDF per past benchmark and a validation table. Needs WeasyPrint. |
| `benchmark_fixed_threshold.py` | Offline benchmark: FLOD's trained models against a fixed rate threshold, evaluated on an already captured training CSV with leave-one-session-out. |

## Offline experiments

| Script | What it does |
|-|-|
| `loso_isolation_forest_portable.py` | Holds the Isolation Forest to the leave-one-session-out standard under the portable feature set. |
| `loso_scaled_validation.py` | Leave-one-session-out validation where only the held-out session is scaled or shifted, for the generalized feature experiment. |
| `evaluate_against_scaled.py` | Scores an already trained model against a held-out CSV it never trained on and reports precision, recall, F1 and the confusion matrix per class. |

## Validation scripts

Each one checks a detection or enforcement objective against the lab and ends
with PASS or FAIL lines and a count. They are listed in Lab Control, so they
can also be run from its dashboard. Scripts marked "gateway" stop or restart the
sensor for a few seconds.

| Script | What it checks |
|-|-|
| `validate_datapath_integrity.sh` | Gateway, as root. The sensor pins no BPF maps, the IPC socket is root owned with the right mode, an unrelated account cannot connect, and the Stage 2 unit is sandboxed. |
| `validate_parser_hardening.sh` | Sends malformed and unusual IPv4 packets through the gateway and reads which source ports the kernel backend recorded. |
| `validate_model_integrity.sh` | Stage 2 refuses a model whose bytes changed after it was saved, and still loads older models with no checksum. |
| `validate_model_lifecycle.sh` | Runs the real training scripts on a subsample: first train, retrain trigger, the previous copy kept, and a candidate trained on shuffled labels rejected. |
| `validate_training_data_trust.sh` | The training data screens and merge provenance: a clean batch passes and a label swapped or copied batch is rejected. |
| `validate_rate_mean_cap.sh` | Two learned baseline guards against a running deployment, including the rate mean cap under a wide crowd surge. |
| `validate_v11_drift.sh` | The V11 dual time scale drift path: a lasting traffic change is accepted and an attack shaped ramp is not. |
| `validate_v12_loss.sh` | The sensor measures receive path loss and acts on it. |
| `validate_v13_sketch.sh` | Source counting stays bounded and keeps its meaning when the exact source table is full, on both backends. |
| `validate_victim_limit.sh` | A flood of forged sources is held back by the victim limit, which drops packets and is released afterwards. |
| `validate_single_ttl_spoof.sh` | A forged source flood with one TTL and one TCP window draws DDoS verdicts on both backends. |
| `validate_firewall_backends.sh` | The same flood against each firewall backend in turn, comparing how fast each enforces, whether forwarded traffic is cut, and what is left after expiry. |
| `validate_v15_interfaces.sh` | The sensor on two ingress interfaces at once: each interface keeps its own reading, and the merged windows read the sum. |
| `validate_v15_egress.sh` | The sensor on two egress interfaces at once, on the lab4 second victim: each egress interface carries its own traffic, on both backends. |
| `validate_v15_counts.sh` | The sensor's per interface packet counts and receive loss against the gateway's own NIC counters, on both backends, with a small libpcap buffer that forces real drops and a kernel run with XDP blocking on (deliberate drops must not read as loss). |

## Lab setup

| Script | What it does |
|-|-|
| `prepare_benchmark_lab.sh` | Installs the boot service that restores the lab's alias addresses, the crowd VM's second link, the victims' listeners and the static route to the lab4 network, then checks that every target answers. Run it after a VM restart; never add the addresses by hand. |

## Presentation

| Script | What it does |
|-|-|
| `present.py` | Walks through the pipeline one stage at a time in the terminal, from `docs/presentation/stages.json`. |

## Configuration files

| File | Used by |
|-|-|
| `benchmark_live.example.env` | Template for `benchmark_live.env`, which holds the lab hosts, keys and traffic commands for the benchmark. The real file is not committed. |
| `validate_rate_mean_cap.example.env` | Template for the settings of `validate_rate_mean_cap.sh`. |
| `validate_v11_drift.example.env` | Template for the settings of `validate_v11_drift.sh`. |
