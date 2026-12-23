# Lab orchestration dashboard: design

Status: draft for approval, 2026-12-19. Branch: `lab-datasets`.

## Intent

People who want to try the FLOD lab currently run shell scripts from a
terminal and read CSV files by hand. The lab dashboard (working name
`labctl`) is a local web app that lets them run every lab script, control
the lab VMs, and read the results from a browser on their own machine.

It is separate from the FLOD dashboard in `stage2/`. It shares no code,
port, database or login with it, and it does not touch detection or
enforcement. Its job is to operate the lab and show what the lab produced.

Audience: the project owner, reviewers of the project, and other
researchers who clone the repository and want to reproduce results without
learning the script layout.

## Goals

1. Every script in `scripts/` and `lab/` can be launched from the browser,
   with its parameters entered in a form, and its output streamed live.
2. VMs can be listed, started, stopped, snapshotted and restored from the
   browser, on four backends: libvirt (`virsh`), raw QEMU, VirtualBox
   (`VBoxManage`) and VMware (`vmrun`). One lab can mix backends.
3. Results (CSV files, benchmark output, validation output) are browsable
   as tables and charts, per run, and past runs stay available.
4. A first run needs only a clone and one start command. The setup page
   reports what is installed, what is missing, and what is blocked by
   permissions.
5. Adding a script to the dashboard is one manifest entry.

## Non-goals

- No changes to detection, enforcement, Stage 1, Stage 2 or the FLOD
  dashboard.
- No remote or multi-user access. The app serves the local machine only.
- No replacement of the scripts. They remain runnable from a terminal and
  stay the source of truth for each procedure.
- No provisioning of VMs from scratch (images, installs, networking). The
  dashboard controls VMs that already exist.
- No scheduling or queueing of multiple jobs.

## Anti-goals

- The terminal workflow and the dashboard must never drift apart. If a
  procedure exists in both, the dashboard calls the script.
- A hypervisor that is missing or unreadable must not break the pages that
  do not need it.
- The dashboard must not become a way to run arbitrary commands. Only
  manifest entries run.

## Constraints

- Python and FastAPI, matching Stage 2, with a plain HTML and JS front end
  and no build step. Dependencies pinned to exact versions.
- Binds to 127.0.0.1 only. A per-start random token is printed at startup
  and required on every request, so another local account on a shared
  machine cannot drive the lab. (Builder call, see Decisions.)
- All subprocesses use an argument list and the resolved absolute path of a
  known binary. No `shell=True`, no command built by string concatenation.
  Script parameters from the form are validated against the types declared
  in the manifest before use.
- Reads are bounded: cap bytes and rows for any log or CSV shown, and clip
  individual fields before rendering.
- Anything rendered from lab output is inserted as plain text, never as
  markup.
- No hardcoded paths that vary by install. Each tool path has an
  environment variable override, then a short list of verified candidate
  locations, then reports "not detected".
- "Not installed" and "present but permission blocked" are reported as
  different states, with different fixes.
- Section by section degradation: one failing VM backend or one unreadable
  results file must not take down the rest of a page.
- Project conventions apply: no em dashes, double hyphens or triple hyphens
  in code, comments, docs or UI copy; short factual comments; test names
  are sentences; test addresses come from the documentation ranges; results
  are described as coming from the simulated lab environment.
- Lab host details live in `lab/lab.conf` (gitignored). The dashboard reads
  and writes that file and never commits it. It must not read key material
  beyond passing the configured key path to `ssh`.

## Approaches considered

**A. Script runner with a manifest.** The app launches existing scripts and
streams output. Every script works on day one, no drift. Limited progress
reporting and cancellation, and scripts need exit codes and parseable
output.

**B. Rewrite the scripts as Python tasks.** Full control, progress, cancel
and retry. A large rewrite that duplicates procedures documented in
`docs/`, and two copies would need to be kept in step.

**C. Use an existing tool (Ansible Semaphore, Rundeck, Cockpit).** Fastest.
Heavy dependency, no results charts, awkward for someone who only clones the
repository.

**Chosen: a hybrid of A and B.** The owner picked it in conversation on
2026-12-19. Each manifest entry has a `kind`: `script` (default, launch the
script) or `task` (a Python function in the app). Scripts may print marker
lines such as `##FLOD progress 3/14` to opt in to a progress bar, and
scripts without markers still run with plain logs. A script is promoted to
a `task` one at a time, only when running it as a script becomes painful.

## Design

### Layout

```
labctl/
  app.py            FastAPI app, routes, token check
  manifest.yaml     every runnable entry: id, title, kind, command, params
  jobs.py           one job at a time, subprocess, log capture, cancel
  vms/              driver interface plus libvirt, qemu, virtualbox, vmware
  results/          readers for CSV and benchmark output, bounded
  static/           HTML, JS, CSS
  tests/
runs/               one folder per run: log, parameters, copied outputs
```

### Manifest entries

Fields: `id`, `title`, `kind` (`script` or `task`), `command` (path relative
to the repository, for `script`), `params` (name, type, default, choices,
help), `needs` (hosts or VMs that must be up), `outputs` (files the run
should collect), `dangerous` (true if it restarts services or overwrites
data, which requires an explicit confirmation in the UI).

The initial manifest covers every script in `scripts/` and every runnable
script in `lab/`, including `run_campaign.sh`, the `rerun_*` and `resume_*`
scripts, `benchmark_live.sh` and its helpers, and the `validate_*.sh` set.
Helper scripts that are only called by other scripts are listed as hidden.

### Jobs

One job at a time, because the lab is one shared network. A job records its
parameters, start and end time, exit code and full log under
`runs/<timestamp>-<id>/`. Output streams to the browser live (server sent
events). Cancel sends SIGTERM to the process group and then SIGKILL after a
grace period. Marker lines update progress. Collected outputs are copied
into the run folder so a later run cannot overwrite them.

### VM drivers

One interface, the same on every backend: `status`, `start`, `stop`,
`force_stop`, `snapshot`, `restore`, `list_snapshots`, `ip`.

| Backend | Mechanism | Notes |
|-|-|-|
| libvirt | `virsh` | Snapshots supported. |
| VirtualBox | `VBoxManage` | Headless start, snapshots supported. |
| VMware | `vmrun` | Workstation and Fusion. |
| Raw QEMU | launch command, pidfile, QMP socket | No daemon, so each VM carries a launch spec in the config. |

Each VM entry in the lab config names its driver, so one lab can mix
backends. Driver detection reports `not installed` or `permission blocked`
per backend. Operations a backend cannot do are reported as unsupported
and hidden in the UI for that VM. Drivers return structured results, and a
failure in one never raises into unrelated pages.

### Pages

1. **Setup:** detected tools per backend, `lab.conf` editor with validation,
   host reachability checks.
2. **VMs:** one row per VM with state, driver, actions.
3. **Scripts:** the manifest as cards grouped by purpose (capture, benchmark,
   validate, train, analyze), each opening a parameter form.
4. **Run:** live log, progress bar, cancel, exit status.
5. **Results:** list of runs, per run the collected files as tables and
   charts, plus comparison of two runs.

## Decisions

Made by the owner in conversation:
- A separate local web app, unrelated to the FLOD dashboard.
- It wraps every script, and it drives the VMs so nobody types SSH commands.
- Hybrid of approaches A and B.
- Backends: libvirt, raw QEMU, VirtualBox, VMware.
- Raw QEMU VMs are started and stopped by the dashboard from a launch spec
  in the config (command line, pidfile, QMP socket).

Builder calls (marked for review):
- VM definitions live in `lab/lab.conf`: each host gains a driver and a VM
  name, and raw QEMU hosts also carry the launch spec. One config file
  stays, and the terminal scripts ignore the new keys.
- Directory name `labctl/`, a per-start access token, and one job at a time.
- Server sent events for log streaming.
- Manifest in YAML.

## Left to the builder

- Port number and start command (suggest `scripts/labctl.sh`).
- Choice of chart library, and which result views to build first.
- The exact marker line grammar, kept small and documented.
- Which scripts are hidden helpers.
- Test strategy for the drivers: fake binaries on `PATH` for unit tests,
  and a manual pass against each real backend where the machine has it.
- Docs: a `docs/labctl.md` page, a README section and a CHANGELOG entry.

## Verification

Per project rules the UI is run and used before it is called done: start the
app, run at least one script end to end, run a VM start and stop on every
backend available on the development machine, and open each results view.
Backends that are not available locally are reported as not verified.
