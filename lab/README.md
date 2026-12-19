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
