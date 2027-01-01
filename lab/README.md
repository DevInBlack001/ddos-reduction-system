# Lab automation

Capture campaigns, datasets, and configuration for the simulated lab
environment: a gateway, an attacker, a crowd host, a victim and a second victim on
the networks described below, driven from the hypervisor. Each session restarts the sensor,
runs a generator from `traffic-gen/` on the attacker or crowd host, switches
the training label at the right moments, and copies back a labelled CSV.

## Layout

| Path | Contents |
|-|-|
| `run_campaign.sh` | Normal, Flash Crowd, and DDoS sessions, one CSV |
| `run_mixed_campaign.sh` | Normal sessions with a Flash Crowd added on top |
| `run_spoof_campaign.sh` | Forged source flood sessions, label 2 |
| `run_ttl_campaign.sh` | TTL-diverse Normal and Flash Crowd sessions |
| `pause_campaign.sh`, `resume_campaign.sh` | Pause a running `run_campaign.sh` at a session boundary and continue it later |
| `rerun_ddos_only.sh`, `rerun_fc_session12.sh`, `rerun_slowloris_only.sh` | Reruns of one part of a campaign, kept as recovery tools |
| `resume_campaign_run2.sh`, `resume_campaign_run2b.sh`, `resume_campaign_run2c.sh` | Resumes of campaign run 2 after interruptions |
| `campaign/` | Shared helpers and session definitions, sourced by the runners |
| `cic_replay/` | CIC-DDoS2019 zero-shot portability replay |
| `docker/nat_crowd/` | Docker-based NAT crowd clients |
| `vm/` | Boot service, libvirt networks (lab3 and lab4), and source list for the lab3 network |
| `vm_datasets/` | Datasets collected on the gateway VM, with `SHA256SUMS` |
| `pcaps/` | Per-phase benchmark captures (the working copy holds checksums only) |
| `raw/` | Full benchmark ingress capture, git-ignored |
| `*.csv` in this folder | Campaign outputs and merged training sets |
| `flod_lab_capture.pcap` | 22 minute header-level capture from a benchmark run |
| `lab.conf.example` | Template for `lab.conf` |

`campaign/` and `vm_datasets/` together form an ETL-style path: capture to
CSV, then cleaning and relabelling, then a merged training set. Their READMEs
say which step is which.

## Lab network

| Network | Subnet | Members |
|-|-|-|
| lab1 | 192.168.15.0/24 | Gateway at .3 (ingress enp2s0), attacker at .104, crowd at .250. Hypervisor bridge `virbr-lab1`. |
| lab2 | 10.0.0.0/24 | Victim at 10.0.0.20, the protected target. |
| lab3 | 192.168.16.0/24 | Second crowd link. Hypervisor bridge `virbr-lab3`, defined in `vm/lab3-network.xml`. Gateway at .3 on this network (ingress enp8s0). |
| lab4 | 192.168.17.0/24 | Second victim at 192.168.17.20 and four more destinations, 192.168.17.21 to .24 (`VICTIM2_ADDRS`, restored at every boot; listener on port 8080), reached from the attacker through the gateway at 192.168.15.3. Hypervisor bridge `virbr-lab4`, defined in `vm/lab4-network.xml`. Behind the gateway's second egress interface, enp9s0. |

The gateway's first egress interface is enp3s0, and the second victim's traffic
leaves through enp9s0. `scripts/validate_v15_egress.sh` measures both. Addresses
above are the defaults in `scripts/prepare_benchmark_lab.sh`.

The crowd VM's second interface (`eth1`) holds the 96 addresses in
`vm/source_lab3.txt` (192.168.16.4 to 192.168.16.99), copied to the crowd as
`/root/source_lab3.txt`. Traffic from 192.168.16.0/24 leaves through the
gateway at 192.168.16.3, arrives on enp8s0, and is routed to 10.0.0.0/24.
To send a generator's traffic through lab3, pass `/root/source_lab3.txt` as
its source file (`SOURCE_IPS_FILE` for Locust). `lab3-network.xml` gives the
bridge 192.168.16.1 and has no `<forward>` element, so libvirt does not route
the network off the hypervisor.

## Setup

```bash
cp lab.conf.example lab.conf
# edit lab.conf: gateway, attacker, crowd and victim hosts, SSH key paths,
# the victim IP and port, and the sensor tuning.
```

`lab.conf` is gitignored (`lab/lab.conf` in the root `.gitignore`). See
"lab.conf" below for what each key drives.

## Dashboard

`scripts/labctl.sh` starts a local web console that runs these scripts and
drives the VMs. See [docs/labctl.md](../docs/labctl.md).

## Campaigns

Labels match the training CSVs: 0 Normal, 1 Flash Crowd, 2 DDoS. Each session
restarts `ddos_stage1` on the gateway with `--capture-mode kernel`, the tuning
from `STAGE1_TUNING`, and `--train-csv` pointing at the remote CSV. It then
waits out warm-up (`WARMUP_S`, default 260 seconds, then until every target is warm) and sets the label by
writing `/run/ddos_stage1/train_label`.

| Campaign | Runner | Sessions | Labels | Session definitions |
|-|-|-|-|-|
| Normal, Flash Crowd, DDoS | `run_campaign.sh` | 18 each | 0, 1, 2 | `campaign/normal.sh`, `campaign/flash_crowd.sh`, `campaign/ddos.sh` |
| Mixed | `run_mixed_campaign.sh` | 8 | 0, then 1 | `campaign/mixed.sh` |
| Spoof | `run_spoof_campaign.sh` | 18 | 2 | `campaign/spoof.sh` |
| TTL | `run_ttl_campaign.sh` | 6 Normal, 6 Flash Crowd | 0, 1 | `campaign/ttl.sh` |

```bash
./run_campaign.sh                       # uses lab/lab.conf
./run_campaign.sh /path/to/other.conf   # or another config
```

Each runner takes `[path/to/lab.conf] [output.csv]`. The scripts state no
total run length; each session includes its warm-up and its own capture
period.

- **Normal** runs 18 `normal_mix` sessions. Session n uses profile
  `(n-1) mod 4 + 1`, so the four profiles cycle.
- **Flash Crowd** runs 18 sessions. Sessions 6, 12 and 18 use
  `wide_crowd_surge`, sessions 3, 9 and 15 use `nat_crowd_dense`, and the
  other 12 use `nat_crowd`.
- **DDoS** runs 18 sessions: 1 `attack_mp`, 2 `low_and_slow`, 3
  `concentrated_low_rate` (`pulse_flood` when `STRUCTURE_FOCUS=0`), 4
  `proto_shift`, 5 `port_fixed_flood`, 6 `fingerprint_chaos`, 7 `slowloris`,
  8 and 9 `low_and_slow`, 10 to 12 `port_fixed_flood`, 13 to 15
  `fingerprint_chaos`, 16 `concentrated_flood`, 17 and 18
  `concentrated_low_rate`. `port_fixed_flood` and `fingerprint_chaos` hold
  rate, entropy, and dominance near ordinary and differ only on source port
  entropy or TCP fingerprint diversity, so no single feature is a shortcut.
- **Mixed** runs 8 sessions. Normal traffic from `normal_mix` runs through
  warm-up and 60 seconds of Normal alone. A Flash Crowd generator then starts
  on top, and label 1 is set 25 seconds later, so Normal-only windows stay
  label 0. Sessions 4 and 8 use `wide_crowd_surge`, sessions 2 and 6 use
  `nat_crowd_dense`, and sessions 1, 3, 5 and 7 use `nat_crowd`.
- **Spoof** runs 18 sessions: 1 to 6 `fixed` (one TTL and window for every
  worker), 7 to 12 `varied` (each worker has its own), and 13 to 18 `mixed`
  (adds `attack_raw_spoof`). `SPOOF_MODES` selects which modes run. Normal
  traffic runs from the start, and the flood starts before label 2 is set, so
  label 0 rows from these sessions can contain flood traffic. The cleaning
  rule is in "Cleaning a forged source capture" in `docs/training.md`.
- **TTL** runs 6 `ttl_normal` sessions (label 0, 120 seconds of capture after
  warm-up) and 6 `ttl_crowd` sessions (label 1), each with parameters drawn at
  random.

Shared setup in `campaign/common.sh`: before a runner's first session it stops
`ddos-stage1` and `ddos-stage2` on the gateway, flushes the `ddos_blocklist`
and `ddos_ratelimit` ipsets, and removes the remote CSV. It then creates the
fixtures. The attacker draws 120 addresses from 198.51.100.0/24. The crowd gets
50 Flash Crowd and 30 Normal aliases (`.120` to `.169` and `.170` to `.199` of
its own /24). The victim runs an HTTP listener that answers with
`http_response.sh`. At the end the fixtures are torn down, `ddos-stage2` and
`ddos-stage1` are started again, and the CSV is copied back.

## Pause and resume

`pause_campaign.sh` creates a pause flag and prints the next session to run.
`run_campaign.sh` checks the flag at the start of every session. A session that
is already running always finishes, so the pause takes effect at the next
session boundary. The campaign then stops the sensor, tears down the fixtures,
starts `ddos-stage1` again, copies the partial training CSV to
`csv_out`, logs `paused before LABEL N` and exits cleanly.

`resume_campaign.sh [conf] [csv_out]` clears the flag and runs `run_campaign.sh`
with `CAMPAIGN_RESUME=1`. Sessions recorded as done are skipped and the remote
training CSV is kept. A run without `CAMPAIGN_RESUME` resets the progress and
any stale flag. `pause_campaign.sh --status` shows progress and whether a pause
is pending, and `--cancel` clears the flag.

Progress lives in `lab/.campaign/` (`done` and `pause`, git-ignored), or in
`CAMPAIGN_STATE_DIR` when set. This is separate from the `resume_campaign_run2*.sh`
scripts below, which are one-off recoveries for a run that was interrupted
without any progress record.

Reruns and resumes:

- `rerun_ddos_only.sh` repeats the DDoS block against a fresh remote CSV.
- `rerun_fc_session12.sh` repeats Flash Crowd session 12.
- `rerun_slowloris_only.sh` repeats the slowloris session.
- `resume_campaign_run2.sh`, `resume_campaign_run2b.sh` and
  `resume_campaign_run2c.sh` continue run 2 from the session where an
  interruption stopped it. They do not call `setup_fixtures`, so the remote
  CSV they append to is kept.

All six are kept as recovery tools and are listed in Lab Control: they resume or repeat part of a campaign after an interruption, so an operator can pick up from where a run stopped.
They are still in the folder.

## lab.conf

Each runner reads a config file given as its first argument, defaulting to
`lab/lab.conf`. The four `run_*` scripts check that the file exists and stop
with a message if it does not. The `resume_*` and `rerun_*` scripts do not
check, so a missing file fails with a less direct error. The shell scripts
source the file as bash, so it should contain only plain assignments.

`labctl` reads the same file as data (`labctl/config.py`) and does not run it.
It accepts a fixed list of keys (the campaign keys below, plus `VMS`), any
`*_HOST` or `*_KEY` key, and the `VM_<name>_*` keys shown in the example. Any
other key makes the Lab Control console refuse the file.

| Key | Used for |
|-|-|
| `GW_HOST`, `GW_KEY` | SSH to the gateway: sensor control, fixtures, CSV copy |
| `GW_INGRESS_IFACE`, `GW_EGRESS_IFACE` | `--interface` and `--egress-interface` on the sensor |
| `ATTACKER_HOST`, `ATTACKER_KEY` | SSH to the attacker: generator scripts, targets, source list |
| `CROWD_HOST`, `CROWD_KEY` | SSH to the crowd: Normal, Flash Crowd and TTL generators, aliases |
| `VICTIM_HOST`, `VICTIM_KEY` | SSH to the victim, which runs the HTTP listener |
| `VICTIM_IP`, `VICTIM_PORT` | Targets file, sensor `--victim-ips`, listener port |
| `STAGE1_TUNING` | Appended to the sensor command line in `start_stage1` |
| `REMOTE_TRAIN_CSV` | CSV path on the gateway for `run_campaign.sh`, the reruns, and the resumes. The mixed, spoof and TTL runners set their own path after sourcing the file. |

Environment variables the campaign scripts read (set in the shell, outside `lab.conf`):

- `WARMUP_S`: least warm-up wait in seconds (default 260)
- `WARMUP_MAX_S`: most the warm-up wait may last (default 700)
- `WARMUP_IDLE_S`: least wait when no warm-up window was logged, as in an idle lab (default 430)
- `STRUCTURE_FOCUS`: 1 (default) keeps each scenario's rate in a narrow band
  around one point, 0 restores the full sweep
- `SPOOF_MODES`: which spoof modes run (default `fixed varied mixed`)
- `SOURCE_IPS_FILE`: source list for Locust, used by the traffic generators

`scripts/prepare_benchmark_lab.sh` does not read `lab.conf`. It takes its
own environment variables (`GATEWAY_HOST`, `VICTIM_HOST`, `CROWD_HOST`,
`ATTACK_HOST`, `KEY_DIR`).

## Output

Each runner copies its CSV back from the gateway to the default path, or to
the second argument if one is given: `campaign_training.csv` for
`run_campaign.sh`, `mixed_training.csv`, `spoof_training.csv`, and
`ttl_training.csv` for the others. Merge a capture into a training set the
same way as any other capture: check session boundaries and the Clean Rule in
`docs/training.md` before trusting any row near a label change.

## Datasets

`.gitignore` ignores `*.csv` and `*.pcap` everywhere except under `lab/`, so
the CSVs and the header-level capture in this folder are checked in. The full
raw capture and the per-phase pcaps are not (see below).

### Campaign CSVs

Labels: 0 Normal, 1 Flash Crowd, 2 DDoS. Counts were taken from the files.

| File | Rows | Label 0 / 1 / 2 | What it is |
|-|-|-|-|
| `campaign_training.csv` | 9,158 | 5,193 / 2,490 / 1,475 | Default output of `run_campaign.sh`. Its rows are the first part of run 1 (9 Dec 2026): every timestamp is in `campaign_training_run1.csv`. Git-ignored. |
| `campaign_training_run1.csv` | 18,978 | 10,702 / 4,615 / 3,661 | Campaign run 1, as captured, 9 to 10 Dec 2026. It is exactly `campaign_training.csv` plus `campaign_training_run1_clean.csv` (checked by timestamp). |
| `campaign_training_run1_clean.csv` | 9,820 | 5,509 / 2,125 / 2,186 | The later part of run 1 (10 Dec 2026, 10:33 to 16:57 UTC), after the lab fixes of that day. Every row is identical to a row of run 1 with the same label, so nothing was relabeled. |
| `campaign_training_run2.csv` | 14,391 | 8,603 / 2,949 / 2,839 | Campaign run 2, including resumed sessions |
| `campaign_training_run3.csv` | 14,189 | 8,111 / 3,220 / 2,858 | Campaign run 3 |
| `campaign_training_ddos_rerun.csv` | 2,905 | 804 / 0 / 2,101 | Output of `rerun_ddos_only.sh` |
| `campaign_training_fc12_rerun.csv` | 219 | 82 / 137 / 0 | Output of `rerun_fc_session12.sh` |
| `campaign_training_slowloris_rerun.csv` | 72 | 20 / 0 / 52 | Output of `rerun_slowloris_only.sh` |
| `campaign_training_clean_normal_fc.csv` | 7,088 | 4,598 / 2,490 / 0 | Normal and Flash Crowd only, captured 9 Dec 2026 (04:06 to 08:12 UTC). 6,413 of its 7,088 timestamps are also in `campaign_training.csv`; the other 675 rows and the steps that produced the file are not recorded. |
| `mixed_training_20261224.csv` | 3,103 | 1,725 / 1,378 / 0 | Output of `run_mixed_campaign.sh`, 24 Dec |
| `ttl_training_20261221.csv` | 3,114 | 2,356 / 758 / 0 | Output of `run_ttl_campaign.sh`, 21 Dec |
| `spoof_training_20261225.csv` | 1,584 | 0 / 0 / 1,584 | Output of `run_spoof_campaign.sh`, 25 Dec, not cleaned |
| `spoof_training_20261227.csv` | 3,873 | 2,009 / 0 / 1,864 | Spoof capture, 27 Dec, not cleaned. Untracked in git. |
| `spoof_training_20261227_clean.csv` | 3,830 | 926 / 0 / 2,904 | The 27 Dec capture after the rate rule in `docs/training.md` |
| `spoof_training_20261228.csv` | 2,176 | 1,365 / 0 / 811 | Spoof capture, 28 Dec, not cleaned. Untracked in git. |
| `spoof_training_20261228_clean.csv` | 2,162 | 604 / 0 / 1,558 | The 28 Dec capture after the rate rule |
| `extra_ddos_training.csv` | 940 | 320 / 0 / 620 | Captured 8 Dec 2026 (09:31 to 10:32 UTC), before the campaign scripts. 778 rows are all-zero idle windows, which training discards. The generator used is not recorded. |
| `extra_entropy_training.csv` | 312 | 66 / 0 / 246 | Captured 8 Dec 2026 (10:40 to 10:57 UTC). The DDoS rows are single source floods (median 16,670 pps, entropy 0, dominance 0.53); 150 rows are all-zero idle windows. The generator used is not recorded. |
| `extra_legit_training.csv` | 1,013 | 653 / 360 / 0 | Captured 8 Dec 2026 (11:01 to 11:25 UTC): Normal and Flash Crowd with median rates of 7 and 270 pps; 112 rows are all-zero idle windows. The generator used is not recorded. |

### Merged training sets

Each version is the previous one plus one capture. Row counts are the file's
own. The lineage column was checked by comparing label counts only, and row
contents were not compared.

| File | Rows | Label 0 / 1 / 2 | Added to the previous version |
|-|-|-|-|
| `training_data_merged_v6_20261211.csv` | 120,975 | 50,983 / 37,817 / 32,175 | Base version. Its inputs are not in `lab/`. |
| `training_data_merged_v7_20261221.csv` | 124,630 | 53,339 / 39,116 / 32,175 | Label 0 rises by 2,356, which matches `ttl_training_20261221.csv`. Label 1 rises by 1,299, where that file has 758, so the composition is not established. |
| `training_data_merged_v8_20261224.csv` | 127,733 | 55,064 / 40,494 / 32,175 | `mixed_training_20261224.csv` (+1,725 and +1,378) |
| `training_data_merged_v9_20261225.csv` | 129,317 | 55,064 / 40,494 / 33,759 | `spoof_training_20261225.csv` (+1,584 label 2) |
| `training_data_merged_v10_20261227.csv` | 133,147 | 55,990 / 40,494 / 36,663 | `spoof_training_20261227_clean.csv` (label 0 +926, label 2 +2,904) |
| `training_data_merged_v11_20261228.csv` | 135,309 | 56,594 / 40,494 / 38,221 | `spoof_training_20261228_clean.csv` (label 0 +604, label 2 +1,558) |

`docs/training.md` names v11 as the current training set, and the CHANGELOG records
v11 for the 28 Dec retrain. `scripts/loso_isolation_forest_portable.py` still defaults to v6, and the 25 Dec
models were trained on v9, so the older versions stay here for reproduction.

### Captures

- **`flod_lab_capture.pcap`** (this folder): 229,489 packets over 1,323
  seconds (about 22 minutes), 18.4 MB, Ethernet, 256-byte snaplen. It is
  header-level: payloads past the snaplen are not present. An earlier version
  of this README described its phases as Normal traffic, a Flash Crowd burst,
  and an attack sweep. No phase schedule in `lab/` confirms that.
- **`raw/flod_lab_benchmark_20261219_ingress.pcap`**: 4.9 GB, Ethernet,
  96-byte snaplen, the 19 Dec ingress capture. `scripts/split_benchmark_pcap.py`
  splits a capture like this into phases. The packet count was not taken.

### `vm_datasets/`

Datasets collected on the gateway VM in the simulated lab environment, copied
here so the data behind the deployed models is available too. Each file has
a checksum in `vm_datasets/SHA256SUMS`, and all twelve match. Files with 13 columns use the same
layout as `training_data_merged_v6_20261211.csv`, ending in `timestamp` and
`label` (0 Normal, 1 Flash Crowd, 2 DDoS). A blank label means the row has
not been reviewed.

| File | Rows | Labels |
|-|-|-|
| `training_data_merged_with_autolabel_20260929.csv` | 67,488 | 20,791 / 25,906 / 20,791 |
| `training_data_v2.csv` | 60,891 | 20,079 / 22,721 / 18,091 |
| `training_data_v3_candidate.csv` | 7,985 | 1,330 / 5,355 / 1,300 |
| `multiclass_overlap_capture.csv` | 13,502 | 3,108 / 4,899 / 5,495 |
| `overlap_capture.csv` | 2,694 | all DDoS |
| `staged_filtered_20260920.csv` | 5,080 | 77 / 1 / 5,002 |
| `auto_labeled_capture_backup_20260920.csv` | 35,965 | 109 / 9,480 / 26,376 |
| `backups_20261215_auto_labeled_capture.csv` | 48,253 | 4,421 / 5,260 / 38,572 |
| `ddos_capture.csv` | 24,586 | unlabeled |
| `backups_20261215_ddos_capture.csv` | 13,584 | unlabeled |
| `backups_20261215_1126_ddos_capture.csv` | 13,739 | unlabeled |
| `anomalous_capture.csv` | 43,837 | unlabeled, 16 columns |

`anomalous_capture.csv` has three extra columns before `label`: `victim_ip`,
`if_score` and `rf_verdict`, for reviewing what the Isolation Forest flagged. The
copy in this dataset was captured before `label` moved to the last column, so its
three columns come after `label`. Read columns by name.
The auto-labeled files were labeled by the confidence-gated job described in
`docs/training.md`, so their labels are model-assigned until a person reviews
them.

### `pcaps/benchmark_20261219/`

Packet captures from one live benchmark session (`scripts/benchmark_live.sh`)
on the simulated lab network, split into one gzip file per traffic phase so
each traffic class can be used on its own. The session ran the kernel backend
and then the libpcap backend, each through the same phases. The files total
1.4 GB, and eight exceed GitHub's file size limit, so they are attached to the
GitHub release `lab-datasets-20261219` and not stored in the repository. Each
release asset is named `<backend>_<phase number>_<phase>.pcap.gz`, with the
backend `kernel` or `pcap`. The phase part is:

- one class alone: `normal`, `flash_crowd`, `attacker`
- two classes together: `normal_flashcrowd`, `normal_attacker`,
  `flashcrowd_attacker`
- all three: `all_three`
- the attacker sweep: `attacker_<variant>` and `normal_attacker_<variant>` for
  `mixed`, `shapeb`, `syn_flood`, `mp_flood`, `single_mp` and `overlap`
- `warmup`: Normal traffic while the sensor learned its baseline

The capture was taken at the gateway's ingress interface with a 96 byte
snaplen, so headers are present and payloads are not. Under the kernel backend
the sensor's XDP program drops blocked sources before the capture point, so
the attack files in `kernel/` hold fewer packets than the same phases in
`pcap/`. Each backend's files cover the same generators and phase lengths.

The capture files are assets of the `lab-datasets-20261219` release and are not
kept in git; a local copy under `lab/pcaps/` is ignored. The working copy holds
only `SHA256SUMS`; the phase files are not present locally.
`lab/pcaps/benchmark_20261219/SHA256SUMS` lists a checksum for every file,
using `kernel/` and `pcap/` folder paths. The release carries its own
`SHA256SUMS` for the flat asset names, which `sha256sum -c` checks after
downloading everything into one folder. To cut a new capture the same way,
run:

```bash
python3 scripts/split_benchmark_pcap.py capture.pcap outdir \
    kernel=<session>/kernel_run1/phase_boundaries.tsv \
    pcap=<session>/pcap_run1/phase_boundaries.tsv
```

The phase times come from `phase_boundaries.tsv`, which the benchmark writes
for each backend run.
