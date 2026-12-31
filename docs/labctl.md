# Lab Control (labctl)

A local web console for the lab. It runs every lab script, shows the output as
it streams, drives the lab VMs, and reads the results back. It is separate from
the FLOD dashboard in `stage2/` and does not need a running gateway.

## Start

```bash
scripts/labctl.sh
```

The first run creates `labctl/.venv` and installs the pinned requirements. The
script prints a link such as `http://127.0.0.1:8765/?token=...`. Open it in a
browser on the same machine.

| Setting | Default | Override |
|-|-|-|
| Port | 8765 | `LABCTL_PORT` |
| Address | 127.0.0.1 only | not configurable |
| Settings file | `lab/lab.conf` | `LABCTL_LAB_CONF` |
| Run folders | `runs/` | `LABCTL_RUNS_DIR` |

The token is new on every start. Every request needs it, and the page removes it
from the address bar after loading. Restart the script to get a new link.

## Pages

| Page | What it does |
|-|-|
| Overview | Machines online, tools ready, what is running now, the last run |
| Machines | Start, stop, snapshot, restore and force stop each VM |
| Playbooks | Every lab script as a card, with search and group filters, a short description and the last run status. Run opens a short form |
| Results | Past runs, their tables and charts, and a comparison of two runs. A run that produced a benchmark report shows a Report (PDF) button that downloads `benchmark_report.pdf` |
| Settings | Tool check, connection test per machine, edit `lab.conf` |

Only one job runs at a time. A running job streams its output and can be
stopped. Each run is kept under `runs/<time>-<id>/` with `log.txt`,
`params.json` and `result.json`. The `outputs/` folder is created only when the
entry lists files under `outputs` and they exist in the repository.

The Validate group runs the `scripts/validate_*.sh` checks, each ending in PASS
or FAIL lines. Four of them cover multi interface capture: `validate_v15_interfaces.sh`
(several ingress interfaces), `validate_v15_counts.sh` (counts and loss against the
NIC counters), `validate_v15_egress.sh` (several egress
interfaces, on the second victim network) and `validate_v15_isolation.sh` (an attack
on one ingress interface while the other carries legitimate traffic, and the reverse,
which takes about 35 minutes on one backend). All four need the lab set up by
`scripts/prepare_benchmark_lab.sh`. `validate_empty_windows.sh` (idle after warm-up, a
trickle before Normal traffic, a trickle under the learning threshold followed by a
flood, and the same sequence with and without the fix, on the capture backend you
choose, about 2 hours for all four scenarios) needs the same lab. So do three more
checks of what enforcement does to legitimate traffic and how loss is handled:
`validate_ttl_crowd.sh` (a Flash Crowd whose clients each keep their own TTL must not
be called a DDoS, and neither may the Normal traffic before it, about 25 minutes per
backend), `validate_flash_crowd_service.sh` (the same crowd run once with Stage 2 stopped
and once with it enforcing, while two client probes measure request success, latency and
throughput, with its pass limits written in the script's header, about 70 minutes per
backend for two crowd types) and `validate_loss_correlation.sh` (a flood with a shrinking
libpcap buffer, with the sensor paused for a short time every few seconds so the small
buffers really drop packets, comparing the corrected rate with the NIC's own counter and checking
that quarantined windows raise no entropy flag, about 30 minutes). `replay_pcap_phases.sh` plays the recorded
packets of a benchmark run back into the gateway and compares the verdicts with the recorded
run, by count and by time window (only the gateway has to run). `validate_v15_isolation.sh`
takes a `--legit-mix` option (steady, bursty, sparse or nat) for the shape of the
legitimate traffic. `benchmark_repeat_sessions.sh` repeats the live benchmark with one set
of floors on both backends, alternating which goes first, and reports the mean, spread and
every session. The Capture group adds `run_ttl_mixed_campaign.sh`, TTL diverse Normal
sessions that gain a TTL diverse Flash Crowd, `run_probe_mix_campaign.sh`, light Normal
sessions that gain a handful of extra legitimate clients, `run_nat_mixed_campaign.sh`,
Normal sessions that gain a crowd behind two shared addresses, and
`run_flow_state_campaign.sh`, sessions of held connections, single UDP packets, a slow
trickle of new connections and long lived Normal clients, and
`run_dataset_campaigns.sh`, every capture campaign in order on the kernel backend and the
four flow and protocol ones on libpcap, and `run_protocol_campaign.sh`, ICMP, UDP, SCTP, GRE and ESP each as a Normal session, a surge
and a flood, and `run_balance_campaign.sh`, extra DDoS sessions of varied shapes. The Validate group adds
`validate_v16_flow_state.sh`, which checks that the connection and flow readings move as
expected on both backends, about 90 minutes.

[labctl-reference.md](labctl-reference.md) lists every card with its script and what it
does. It is written by `scripts/make_labctl_reference.py` from the manifest, and a test
fails when it is out of date. The wiki page *Lab Control reference* adds each card's
command line, its parameters, the commands behind the Machines buttons and how every
script works.

## Machines and backends

Machines are defined in `lab/lab.conf`. With no `VMS=` line, labctl lists the
libvirt VMs on this host, skipping names that start with `flare`. Detection
covers libvirt only. VirtualBox, VMware and QEMU machines must be listed in
`VMS=`, and once `VMS=` is set only those machines show, with no libvirt
detection. See `lab/lab.conf.example` for one block
per backend.

| Driver | Tool | Notes |
|-|-|-|
| `libvirt` | `virsh` | URI from `LABCTL_LIBVIRT_URI`, default system |
| `virtualbox` | `VBoxManage` | |
| `vmware` | `vmrun` | Host type `ws`, change with `LABCTL_VMWARE_TYPE` |
| `qemu` | `qemu-system-*` | Started from a launch command in the config, with a pidfile and a QMP socket |

Tool paths can be set with `LABCTL_VIRSH`, `LABCTL_VBOXMANAGE`, `LABCTL_VMRUN`,
`LABCTL_QEMU`, `LABCTL_SSH` and `LABCTL_RSYNC`. A missing tool shows as Not
installed. A tool that exists but cannot be used shows as No access.

Verified on the development machine: libvirt and raw QEMU against real
processes, VMware read only, SSH only against a stand-in. VirtualBox start and
stop are not verified because its kernel module was not loaded.

## Adding a playbook

Playbooks come from `labctl/manifest.yaml`. An entry looks like this:

```yaml
- id: rerun-ddos-only
  title: Rerun the DDoS block only
  group: capture
  kind: script
  command: lab/rerun_ddos_only.sh
  needs: [gateway, attacker, victim]
  dangerous: true
  params:
    - {name: conf, type: path, position: 1, default: lab/lab.conf}
```

`kind: script` runs the file named in `command`, relative to the repository. `kind: task` is
accepted by the manifest loader but cannot run yet: the job runner only launches `script` entries, and
starting a `task` entry is refused. Parameter types are `str`, `int`, `float`, `bool`, `path` and
`choice`. A parameter has either a `flag` or a `position`, and may be `required`
or `multiple`. Mark an entry `dangerous: true` to require a confirmation, or
`hidden: true` to keep it off the Playbooks page.

An entry may list `outputs`, repository relative files copied into the run folder when the
job ends. A pattern with `*` copies the newest matching file written during the job, which is
how the benchmark entries bring `benchmark_report.pdf` into their run. The run file download
route, `GET /api/runs/<run>/download/<file>`, serves any file of a run as an attachment with
a content type chosen from its extension (a PDF as `application/pdf`), refuses symlinks and
caps the size at 64 MB.

Two playbooks in the benchmark group write the PDF report (see
[benchmark-backends.md](benchmark-backends.md#pdf-report)): `make-benchmark-report` for one
benchmark folder, and `make-benchmark-report-backfill` for every past benchmark. Both
list the dates that have benchmarks as tick boxes, so several days can be reported in
one run. A parameter can name an option list with `options_from` in the manifest; the
list comes from a fixed command in `labctl/options.py` and is served at
`/api/options/<name>`.

A script can report progress by printing a line like this:

```
##FLOD progress 3/10
```

The run page shows it as a bar.

## Tests

The labctl suite is pytest, pinned in `labctl/requirements.txt`, and is separate
from `scripts/test.sh`. After `scripts/labctl.sh` has created the venv:

```bash
labctl/.venv/bin/python -m pytest labctl/tests
```

It runs 188 tests.

## Safety

- The server listens on 127.0.0.1 only and checks the token on every request.
- Commands run as an argument list, never through a shell.
- Values that start with a dash, paths outside the repository and unknown
  parameters are refused.
- `lab.conf` is read as data. Saving rejects values with quotes, backticks,
  backslashes, newlines or `$` (except `$HOME`), because the lab scripts source
  that file.
- File and table reads are capped by size, rows, fields and columns.
- The install, update, uninstall and run scripts check for root themselves and
  stop with an error when not run as root. labctl does not check this, so start
  it as root to use them.
