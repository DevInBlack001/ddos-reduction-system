# Lab Control (labctl)

Lab Control is a local web console for the simulated lab environment. It runs
the lab scripts from a browser, streams their output as they run, starts and
stops the lab VMs, and reads the results of past runs back into tables and
charts. It is separate from the FLOD dashboard in `stage2/` and does not need a
running gateway.

The full operator guide is [docs/labctl.md](../docs/labctl.md). The design
spec and plan are in
[docs/superpowers/specs/2026-12-19-lab-orchestration-dashboard-design.md](../docs/superpowers/specs/2026-12-19-lab-orchestration-dashboard-design.md)
and
[docs/superpowers/plans/2026-12-19-lab-orchestration-dashboard.md](../docs/superpowers/plans/2026-12-19-lab-orchestration-dashboard.md).

## Starting it

```bash
scripts/labctl.sh
```

The first run creates `labctl/.venv` and installs the pinned requirements from
`labctl/requirements.txt`. Later runs reinstall only when that file is newer
than the venv. The script prints a link such as
`http://127.0.0.1:8765/?token=...`. Open it in a browser on the same machine.

| Setting | Default | Override |
|-|-|-|
| Port | 8765 | `LABCTL_PORT` |
| Address | 127.0.0.1 only | not configurable |
| Lab settings file | `lab/lab.conf` | `LABCTL_LAB_CONF` |
| Run folders | `runs/` at the repository root | `LABCTL_RUNS_DIR` |
| libvirt URI | `qemu:///system` | `LABCTL_LIBVIRT_URI` |

A random token is generated on every start and printed with the link. Every
request needs it, either as the `X-Labctl-Token` header or as a `token` query
parameter. The page moves the token into session storage and removes it from
the address bar after loading. Restarting the script produces a new link.

## Folder layout

Generated folders (`.venv/`, `.pytest_cache/`, `__pycache__/`) and the `runs/`
folder are not listed.

```
labctl/
  README.md              this file
  __init__.py            marks labctl as a package, empty
  __main__.py            entry point: makes the token, prints the link, starts uvicorn on 127.0.0.1
  app.py                 creates the FastAPI app, loads the manifest, checks the token, mounts the routes
  config.py              reads lab/lab.conf as data (never sourced), validates keys and VM specs
  jobs.py                runs one script at a time, streams its output, writes the run folder
  manifest.py            loads manifest.yaml, validates entries and parameters, builds the argument list
  manifest.yaml          the playbook list: 71 entries in five groups
  requirements.txt       pinned runtime and test dependencies
  results.py             bounded CSV reader, column summaries and run-to-run comparison
  routes_jobs.py         /api/jobs: start, status, cancel, live event stream, and /api/runs
  routes_results.py      /api/runs/<id>/files and /api/compare
  routes_setup.py        /api/setup: tool check, lab.conf view and save, per-machine connection check
  routes_static.py       / (the page, with the token filled in) and /static/app.js and style.css
  routes_vms.py          /api/vms: machine status and start, stop, snapshot, restore and force stop
  setup.py               tool detection report, lab.conf validation and atomic writing, SSH reachability check
  static/index.html      the page shell: sidebar with five pages and the main view
  static/app.js          all page logic: Overview, Machines, Playbooks, Results, Settings
  static/style.css       the dark theme and layout
  vms/__init__.py        picks the driver for a VM spec (ErrorDriver for a bad spec)
  vms/base.py            shared VM result types, the state list, the tool runner and failure classifier
  vms/detect.py          finds a hypervisor tool: environment override, PATH, then fixed candidates
  vms/libvirt.py         libvirt driver through virsh, and libvirt VM discovery
  vms/qemu.py            raw QEMU driver: pidfile and QMP socket, launched from lab.conf
  vms/virtualbox.py      VirtualBox driver through VBoxManage
  vms/vmware.py          VMware driver through vmrun
  tests/conftest.py      puts the repository root on sys.path for the tests
  tests/fakebin/         stand-in tools the tests put first on PATH (see below)
  tests/fixtures/        small shell scripts the job tests run as lab scripts
  tests/test_*.py        the test suite, 14 files
```

Stand-in tools in `tests/fakebin/`:

| File | Stands in for | What it does |
|-|-|-|
| `qemu-system-fake` | `qemu-system-*` | writes a pidfile and a QMP socket, logs its arguments |
| `ssh` | `ssh` | logs its arguments, fails with `FAKE_FAIL` text when set |
| `VBoxManage` | `VBoxManage` | logs its arguments and prints the kernel module warning |
| `virsh` | `virsh` | logs its arguments, keeps domain state in `FAKE_STATE` |
| `vmrun` | `vmrun` | logs its arguments, keeps running `.vmx` paths in a state file |

Fixture scripts in `tests/fixtures/`:

| File | Behaviour under test |
|-|-|
| `ok.sh` | prints one line and exits 0 |
| `fail.sh` | prints a line and exits 3 |
| `silent.sh` | exits 0 with no output |
| `progress.sh` | prints three `##FLOD progress` markers |
| `slow.sh` | sleeps 30 seconds, used for cancellation |
| `flood.sh` | writes about 3 MB of output at once, used for the view cap |
| `spawn_children.sh` | starts a background child and records its pid, used for process group cleanup |
| `writes_output.sh` | writes a file given as its argument, used for copying outputs |

## Pages

| Page | What it does |
|-|-|
| Overview | Machines online, tools ready, the job now running, the last run and the five most recent runs |
| Machines | Status of each VM, and start, stop, snapshot, restore and force stop where the driver supports them |
| Playbooks | Every visible manifest entry as a card, with search, group filters, the description and the last run status. Run opens a form built from the entry's parameters |
| Results | Past runs, their files, CSV tables with summaries, and a comparison of two runs on a chosen CSV |
| Settings | Tool check, a connection test per machine, and the lab settings file editor |

## How a job runs

1. `POST /api/jobs` names an entry and its parameters. The server looks the
   entry up in the manifest, refuses a dangerous entry unless `confirm` is
   true, validates every value, and builds the argument list.
2. If another job is still running, the request is refused with 409. Only one
   job runs at a time.
3. A folder `runs/<YYYYmmdd-HHMMSS>-<entry id>/` is created. A second job in the
   same second gets a `-2`, `-3` and so on suffix. The submitted parameters are
   written to `params.json`.
4. The script starts as a new process group with stdin closed, its working
   directory set to the repository root, and stdout and stderr joined. It is
   never run through a shell.
5. Output is written to `log.txt` as it arrives and sent to the browser over a
   server-sent event stream at `/api/jobs/<id>/events`. Each line is cut at 8192
   characters. The browser view keeps about 1 MB of recent lines, and the
   full output stays in `log.txt`.
6. A line that matches `##FLOD progress N/M` updates the progress bar on the run
   page. Any other line is shown as log text.
7. When the process exits, its status is `done` (exit 0), `failed` (any other
   exit) or `cancelled` (if cancel was requested). Files named under the
   entry's `outputs` are copied into `outputs/` when they exist, are regular
   files inside the repository, and are 256 MB or smaller. `result.json` is
   written last. It holds the job summary and the parameters.

Cancelling sends SIGTERM to the whole process group, then SIGKILL after 5
seconds if the job has not ended.

A run folder with a `result.json` is listed on the Results page. Files in a run
folder are served only if they are regular files, not symlinks. A CSV file is
read with a cap of 5000 rows, 2 MB of input, 200 characters per field and 200
columns. Other files are served as text up to 200 KB.

## The manifest

`labctl/manifest.yaml` has one top-level key, `entries`, holding a list. Each
entry is one playbook.

| Field | Required | Meaning |
|-|-|-|
| `id` | yes | Unique. Letters, digits, hyphens and underscores, starting with a letter. Used in URLs and run folder names |
| `title` | yes | The name shown on the card |
| `group` | in practice yes | One of the groups below. Shown as the filter |
| `kind` | yes | `script` runs a file. `task` is accepted by the loader but cannot run yet |
| `command` | yes for `script` | File path relative to the repository. Must be a file inside the repository |
| `description` | no | Short text on the card. 58 of the 71 entries have one |
| `params` | no | List of parameters, 47 entries have them |
| `needs` | no | List of hosts or VMs the run depends on, shown as chips on the card. The server does not check them |
| `outputs` | no | List of repository-relative files to copy into the run folder after the run. One entry uses it |
| `dangerous` | no | `true` makes the server refuse the start unless `confirm` is set. The page asks first. 26 entries |
| `hidden` | no | `true` removes the entry from the Playbooks page and from `GET /api/scripts`. It can still be started by its id. 13 entries |

Each parameter under `params` has these fields:

| Field | Meaning |
|-|-|
| `name` | Lowercase letters, digits and underscores, starting with a letter |
| `type` | `str`, `int`, `float`, `bool`, `path` or `choice` |
| `default` | Used when the form value is empty |
| `choices` | Required for `choice` |
| `help` | Text shown under the form field |
| `flag` | Passed as `flag value`. A `bool` adds only the flag, and only when true |
| `position` | Passed as a positional argument, in ascending order |
| `required` | The run is refused when no value is given |
| `multiple` | Accepts a list. Each value is passed with the flag, once per value |

A parameter has a `flag`, a `position`, or both. Positional values must not
leave a gap: a later positional value needs the earlier one set.

A `script` runs with `python` (the interpreter running labctl) for `.py`, with
`bash` for `.sh`, and directly for anything else.

The groups and their entry counts, counted from the file:

| Group | Label on the page | Entries |
|-|-|-|
| `capture` | Capture | 21 |
| `train` | Train | 17 |
| `validate` | Validate | 13 |
| `benchmark` | Benchmark | 12 |
| `install` | Setup | 8 |

Total: 71 entries, 26 dangerous, 13 hidden.

A minimal entry:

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

### Adding a script to the manifest

1. Put the script inside the repository, normally under `lab/` or `scripts/`.
   Labctl refuses a command that resolves outside the repository.
2. Add an entry under the right group in `labctl/manifest.yaml`. Use a unique
   `id`, a `title`, and `kind: script`.
3. Declare each parameter the script reads. Give it a `flag` or a `position`
   that matches the script's own interface. Use `path` for files, which the
   server limits to the repository and the runs folder.
4. Set `dangerous: true` for anything that writes to the lab VMs, captures
   traffic, or changes the gateway.
5. Set `needs` to the hosts the script uses, so the card shows them.
6. Print `##FLOD progress N/M` lines if the script runs long enough to need a
   progress bar.
7. Run the test suite. If the script writes files the Results page should
   show, list them under `outputs`.

Keep `hidden: true` for helper scripts that a campaign calls. They then stay
off the page but remain reachable through the API.

## Machines and VM backends

Machines come from `lab/lab.conf`. The file is read as data and never sourced.
Its keys are limited to a fixed list (`VMS`, `GW_INGRESS_IFACE`,
`GW_EGRESS_IFACE`, `VICTIM_IP`, `VICTIM_PORT`, `STAGE1_TUNING`,
`REMOTE_TRAIN_CSV`), `<NAME>_HOST` and `<NAME>_KEY`, and
`VM_<name>_DRIVER`, `VM_<name>_NAME`, `VM_<name>_QEMU_CMD`,
`VM_<name>_QEMU_PIDFILE` and `VM_<name>_QEMU_QMP`. Any other key is an error.
`lab/lab.conf.example` shows one block per backend.

If `VMS` is not set, labctl lists the libvirt domains on this host, skipping
names that start with `flare`. If `VMS` is set, only those machines are shown
and libvirt discovery is not used. VirtualBox, VMware and QEMU machines must be
listed in `VMS`.

| Driver | Tool | Actions supported |
|-|-|-|
| `libvirt` | `virsh` | all |
| `virtualbox` | `VBoxManage` | all |
| `vmware` | `vmrun` | all |
| `qemu` | `qemu-system-*` | all except `ip` |

The actions are `start`, `stop`, `force_stop`, `snapshot`, `restore`,
`list_snapshots` and `ip`. The machine card only offers the actions its driver
supports. Snapshot names may contain letters, digits, dots, underscores and
hyphens, up to 64 characters.

QEMU machines are started from `VM_<name>_QEMU_CMD`, tracked with a pidfile,
and driven over a QMP socket. VMware runs as host type `ws` unless
`LABCTL_VMWARE_TYPE` is set.

Tool paths can be set with `LABCTL_VIRSH`, `LABCTL_VBOXMANAGE`,
`LABCTL_VMRUN`, `LABCTL_QEMU`, `LABCTL_SSH` and `LABCTL_RSYNC`. Lookup order is
the override, then `PATH`, then `/usr/bin` and `/usr/local/bin`. A tool that is
not found shows as **Not installed**. A tool that exists but is not executable
by this user, or that fails with a permission error, shows as **No access**.
A VM whose name or driver does not check out shows as an error.

The Settings page runs a reachability check over SSH per machine, with
`BatchMode` and a five second connect timeout.

Verified on the development machine: libvirt and raw QEMU against real
processes, VMware read only, SSH only against a stand-in. VirtualBox start and
stop are not verified because its kernel module was not loaded.

## API

Every route except `/` and `/favicon.ico` needs the token.

| Method and path | Purpose |
|-|-|
| `GET /api/health` | liveness check |
| `GET /api/scripts` | visible manifest entries |
| `POST /api/jobs` | start a job: `entry_id`, `params`, `confirm` |
| `GET /api/jobs/current` | the running job, or `null` |
| `GET /api/jobs/{id}` | one job's summary |
| `POST /api/jobs/{id}/cancel` | stop a job |
| `GET /api/jobs/{id}/events` | live output as server-sent events: `log`, `progress`, `status` |
| `GET /api/runs` | past runs, newest first |
| `GET /api/runs/{id}/files` | files in a run folder, up to 500 |
| `GET /api/runs/{id}/files/{name}` | one file, as CSV view or text |
| `GET /api/compare?a=&b=&file=` | column means of two runs and the change between them |
| `GET /api/vms` | machine status |
| `POST /api/vms/{name}/{action}` | run a machine action, with `snapshot` in the body where needed |
| `GET /api/setup` | tool report and the lab settings file |
| `PUT /api/setup/conf` | validate and save the lab settings file |
| `POST /api/setup/check/{vm}` | reachability check for one machine |

Run ids must match `YYYYMMDD-HHMMSS-<id>`, so a request cannot point outside the
runs folder.

## Safety

- The server listens on 127.0.0.1 only and checks the token on every request,
  compared in constant time.
- Commands run as an argument list, never through a shell.
- A parameter value may not start with a dash, may not contain NUL or newline
  characters, and may be at most 4096 characters. Unknown parameter names are
  refused. Path values must resolve inside the repository or the runs folder.
- `dangerous` entries are refused unless the start request sets `confirm`. The
  page asks for the confirmation before it sends the request.
- `needs` is informational only. It is shown on the card and not checked
  before a run starts.
- Symlinks are not followed when serving run files or copying outputs.
- Saving `lab/lab.conf` rejects values with quotes, backticks, backslashes,
  newlines or `$` (except `$HOME`), because the lab scripts source that file.
  The save is written to a temporary file and renamed into place.
- File and table reads are capped by size, rows, fields and columns. Job output
  kept in the browser view is capped at about 1 MB.
- The install, update, uninstall and run scripts each check for root and stop
  with an error if they are not run as root. labctl does not check this, so
  start labctl as root to use them.

## Tests

The labctl suite is pytest, pinned in `labctl/requirements.txt`, and is
separate from `scripts/test.sh`. From the repository root:

```bash
stage2/venv/bin/python3 -m pytest labctl/tests -q
```

The same suite runs with `labctl/.venv/bin/python -m pytest labctl/tests` once
`scripts/labctl.sh` has created that venv.

Current result: 166 passed (checked 2026-12-28).

The tests run the real job runner against the fixture scripts, the real VM
drivers against the stand-in tools in `tests/fakebin/`, and the HTTP routes
through FastAPI's test client. They do not start a browser.

## Further reading

[docs/labctl.md](../docs/labctl.md) covers the pages, the start options and the
safety rules for operators.
