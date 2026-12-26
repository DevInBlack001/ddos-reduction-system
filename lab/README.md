# Lab automation

Scripts that drive a full training-data capture campaign against a real lab
network: restart Stage 1 fresh per session, run a generator from
`traffic-gen/` on the attacker or crowd host, flip the training label at the
right moments, and collect the resulting CSV.

## Setup

```bash
cp lab.conf.example lab.conf
# edit lab.conf: your gateway/attacker/crowd/victim hosts, SSH keys, and
# victim IP/port. lab.conf is gitignored, never committed.
```

Every script here sources `lab.conf` (or a path you pass as the first
argument) and nothing else, so lab.conf is the only thing that needs to
change to point this at a different lab, VM provider, or host layout.

## Dashboard

`scripts/labctl.sh` starts a local web console that runs these scripts and
drives the VMs. See [docs/labctl.md](../docs/labctl.md).

## Running a campaign

```bash
./run_campaign.sh                      # uses ./lab.conf
./run_campaign.sh /path/to/other.conf  # or point at a different lab
```

Captures 4 Normal, 4 Flash Crowd, and 6 DDoS sessions (see
`traffic-gen/README.md` for what each generator varies), restoring the
gateway's production `ddos-stage1` service when it finishes. Expect this to
run for roughly two hours; it is meant to run unattended once started.

The Flash Crowd sessions include two `nat_crowd_dense` runs deliberately
tuned to land in the same rate/entropy/dominance range as the DDoS sessions,
and the DDoS sessions include `port_fixed_flood` and `fingerprint_chaos`,
which hold rate, entropy, or dominance near-ordinary and only differ on
source port entropy or TCP fingerprint diversity. The point of both is to
keep any single feature from being a free shortcut, so the classifier has
to use the full feature set rather than memorizing rate or protocol alone.

## Output

`campaign_training.csv` next to this script (or the path you pass as the
second argument to `run_campaign.sh`), copied from the gateway once the
campaign finishes. Merge it into the project's training set the same way
every other capture in this project has been merged: check session
boundaries and the Clean Rule in `docs/training.md` before trusting any row
near a label change.

## Published artifacts

A few real outputs from this project's own lab are checked into this
directory, as an exception to the blanket `*.csv`/`*.pcap` ignore
everywhere else, so anyone cloning the repo can validate against the same
data this project trains on without first standing up a lab of their own.

- **`training_data_merged_v6_20261211.csv`**, the canonical merged training
  set (109,899 rows, 21+ sessions across Normal, Flash Crowd, and DDoS) the
  current production models are trained on. A copy of
  `training_data/real/2026-12-11/training_data_merged_v6_20261211.csv`.
- **`campaign_training_run1.csv`/`run2.csv`/`run3.csv`**, and the smaller
  rerun/extra-capture files alongside them, the individual campaign runs
  the merged set above was built from, unmerged, for anyone who wants to
  see the raw per-session data rather than the merged result.
- **`flod_lab_capture.pcap`**, a real capture off the lab gateway's ingress
  interface during a live benchmark run (22 minutes, 229,489 packets, 18MB):
  continuous Normal traffic, a deliberate Flash Crowd burst, and the tail of
  an attack-type sweep (single-source and overlap-pattern floods), all
  overlapping against the same five protected targets. Captured with a
  256-byte snaplen, the same truncation Stage 1 itself uses, so payloads
  past the header are not present; this is a header-level capture, not a
  full-packet one.

### `vm_datasets/`

Datasets collected on the gateway VM in the simulated lab environment, copied
here so the data behind the deployed models is available too. Each file has
a checksum in `vm_datasets/SHA256SUMS`. Files with 13 columns use the same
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

`anomalous_capture.csv` has three extra columns after `label`: `victim_ip`,
`if_score` and `rf_verdict`, for reviewing what the Isolation Forest flagged.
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
kept in git; a local copy under `lab/pcaps/` is ignored.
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
