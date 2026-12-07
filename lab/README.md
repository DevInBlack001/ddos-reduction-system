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
