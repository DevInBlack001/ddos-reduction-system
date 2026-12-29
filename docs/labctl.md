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
| Results | Past runs, their tables and charts, and a comparison of two runs |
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
`scripts/prepare_benchmark_lab.sh`. `validate_empty_windows.sh` (legitimate traffic,
then an idle period, checking that the entropy baseline does not move, about 18
minutes) needs the same lab.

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

It runs 166 tests.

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
