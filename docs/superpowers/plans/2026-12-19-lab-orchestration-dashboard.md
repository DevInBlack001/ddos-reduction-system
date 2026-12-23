# Lab orchestration dashboard (labctl) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A local web app, `labctl/`, that runs every lab script from forms, controls lab VMs on libvirt, raw QEMU, VirtualBox and VMware, and browses run results.

**Architecture:** FastAPI app bound to 127.0.0.1 with a per-start token. A YAML manifest lists runnable entries of kind `script` (launch an existing script) or `task` (a Python function). A job runner executes one job at a time and stores each run under `runs/`. A VM driver interface has four backends, selected per VM from `lab/lab.conf`.

**Tech Stack:** Python 3.14, FastAPI 0.141.1, uvicorn 0.52.4, PyYAML 6.0.3 (versions already pinned by `stage2/requirements.txt`), pytest, plain HTML and JS.

**Spec:** `docs/superpowers/specs/2026-12-19-lab-orchestration-dashboard-design.md`

## Global Constraints

- Binds to `127.0.0.1` only; every request needs the per-start token.
- Subprocesses use an argument list and a resolved absolute binary path; no `shell=True`, no string-built commands.
- Tool paths: environment variable override first (`LABCTL_VIRSH`, `LABCTL_VBOXMANAGE`, `LABCTL_VMRUN`, `LABCTL_QEMU`, `LABCTL_SSH`), then candidate locations, then "not detected".
- "Not installed" and "permission blocked" are separate states.
- One job at a time. Reads of logs and CSVs are bounded (cap bytes and rows, clip fields). Lab output is rendered as plain text.
- Dependencies pinned to exact versions in `labctl/requirements.txt`.
- No em dash, double hyphen or triple hyphen in code, comments, docs or UI copy. Comments are short. Test names are sentences. Test addresses come from `192.0.2.x`, `198.51.100.x`, `203.0.113.x`. Results are described as from the simulated lab environment.
- `lab/lab.conf` is never committed. Commit subjects stay under 72 characters, with no body and no `Co-Authored-By` or `Claude-Session` trailers (the owner's standing preference).

## Review Focus

- A `lab.conf` with a missing or misspelled VM driver name: the VMs page shows that VM as misconfigured and the other VMs still work.
- A script that prints nothing, or prints a million lines: the run finishes and the log view is capped, with the full log on disk.
- A parameter value containing spaces, quotes, `;` or `$(...)`: it reaches the script as one literal argument.
- A hypervisor whose binary is missing, or present but the user lacks permission: each reports its own state and no page returns a 500.
- A CSV with a malformed row, an enormous field or a thousand columns: the results view shows what it can and reports the skipped rows.
- Cancel pressed during a job whose script spawned children: the whole process group ends.

---

### Task 1: App skeleton, token auth and `lab.conf` parsing

**Files:**
- Create: `labctl/app.py`, `labctl/config.py`, `labctl/requirements.txt`, `labctl/tests/test_app.py`, `labctl/tests/test_config.py`, `scripts/labctl.sh`
- Modify: `.gitignore` (add `runs/`)

**Interfaces:**
- Produces: `config.parse_lab_conf(path: Path) -> dict[str, str]` (reads `KEY="value"` lines without sourcing, expands only `$HOME`), `config.vm_specs(conf: dict) -> list[VmSpec]`, `VmSpec(name: str, driver: str, vm_name: str, host: str, key: str, qemu: QemuSpec | None)`, `QemuSpec(cmd: str, pidfile: str, qmp: str)`, `app.create_app(token: str, repo_root: Path, runs_dir: Path) -> FastAPI`.
- `lab.conf` VM keys: `VMS="gateway attacker crowd victim"`, then per VM `VM_<name>_DRIVER` (`libvirt|virtualbox|vmware|qemu`), `VM_<name>_NAME`, and for qemu `VM_<name>_QEMU_CMD`, `VM_<name>_QEMU_PIDFILE`, `VM_<name>_QEMU_QMP`. Host and key come from the existing `<NAME>_HOST` and `<NAME>_KEY` keys (uppercased).

- [ ] **Step 1: Write failing tests.** `test_config.py`: `test_parse_lab_conf_reads_quoted_values_without_executing_them` (a value `"$(touch x)"` is returned literally and no file `x` exists), `test_vm_specs_reports_unknown_driver_as_misconfigured` (driver `vbox` yields a spec with `error` set). `test_app.py`: `test_request_without_token_is_rejected_with_401`, `test_request_with_token_returns_200_on_health`.
- [ ] **Step 2: Run** `python -I -m pytest labctl/tests -q`. Expected: FAIL (modules missing).
- [ ] **Step 3: Implement** `config.py` and `create_app` with a dependency checking header `X-Labctl-Token` or `?token=`. `scripts/labctl.sh` creates a venv under `labctl/.venv`, installs `labctl/requirements.txt`, generates the token with `secrets.token_urlsafe(24)`, prints `http://127.0.0.1:<port>/?token=...` and runs uvicorn on `127.0.0.1`. Default port 8765, override `LABCTL_PORT`.
- [ ] **Step 4: Run tests.** Expected: PASS.
- [ ] **Step 5: Commit** `git commit -m "Add labctl skeleton with token auth"`.

### Task 2: Manifest loader and parameter validation

**Files:**
- Create: `labctl/manifest.py`, `labctl/manifest.yaml`, `labctl/tests/test_manifest.py`

**Interfaces:**
- Consumes: `create_app` from Task 1.
- Produces: `manifest.load(path: Path) -> list[Entry]`, `Entry(id, title, kind, command, params: list[Param], needs: list[str], outputs: list[str], dangerous: bool, hidden: bool, group: str)`, `Param(name, type, default, choices, help)` with types `str|int|float|bool|path|choice`, `manifest.build_argv(entry: Entry, values: dict[str, str], repo_root: Path) -> list[str]`, `manifest.ManifestError`. Routes `GET /api/scripts`.

- [ ] **Step 1: Write failing tests.** `test_build_argv_passes_values_with_shell_metacharacters_as_one_argument` (value `a b; $(id) "x"` is a single argv element), `test_build_argv_rejects_int_param_given_text`, `test_build_argv_rejects_choice_outside_choices`, `test_build_argv_rejects_command_outside_repository` (command `../../bin/sh`), `test_load_rejects_duplicate_ids`, `test_every_script_in_scripts_and_lab_has_a_manifest_entry` (compares the manifest against `scripts/*.sh`, `scripts/*.py`, `lab/*.sh`, `lab/campaign/*.sh`, `lab/cic_replay/*.sh`, ignoring `lib-toolchain.sh`, `common.sh`).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** `manifest.py` (YAML via `yaml.safe_load`; a path param resolves under the repository or the runs folder). Write `manifest.yaml` with one entry per script, grouped `capture`, `benchmark`, `validate`, `train`, `analyze`, `install`. Read each script's header and `usage` text for the params. Mark `install.sh`, `update.sh`, `uninstall.sh` and the `rerun_*` and `resume_*` scripts `dangerous: true`. Mark `common.sh`, `lib-toolchain.sh`, the per-phase `lab/campaign/*.sh` and `benchmark_*` helper scripts `hidden: true`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add labctl manifest and param validation"`.

### Task 3: Job runner, logs, markers and cancel

**Files:**
- Create: `labctl/jobs.py`, `labctl/tests/test_jobs.py`, `labctl/tests/fixtures/` (tiny scripts: `ok.sh`, `fail.sh`, `silent.sh`, `spawn_children.sh`, `progress.sh`, `flood.sh`)
- Modify: `labctl/app.py` (routes)

**Interfaces:**
- Consumes: `Entry`, `build_argv`.
- Produces: `jobs.JobManager(runs_dir: Path)` with `start(entry: Entry, argv: list[str], params: dict) -> Job` (raises `JobBusy` when one is running), `cancel(job_id: str) -> None`, `get(job_id) -> Job`, `list_runs() -> list[RunSummary]`. `Job(id, entry_id, status: queued|running|done|failed|cancelled, exit_code, started, ended, progress: tuple[int, int] | None)`. Run folder `runs/<YYYYmmdd-HHMMSS>-<entry id>/` holds `log.txt`, `params.json`, `result.json`, `outputs/`. Marker grammar: a line `##FLOD progress <n>/<total>`. Routes: `POST /api/jobs`, `GET /api/jobs/{id}`, `GET /api/jobs/{id}/events` (server sent events: `log`, `progress`, `status`), `POST /api/jobs/{id}/cancel`, `GET /api/runs`.

- [ ] **Step 1: Write failing tests.** `test_job_records_exit_code_and_log_for_a_failing_script`, `test_second_job_while_one_runs_is_refused`, `test_progress_marker_updates_progress_and_is_kept_in_the_log`, `test_silent_script_finishes_with_empty_log`, `test_log_view_is_capped_but_full_log_stays_on_disk` (flood fixture), `test_cancel_ends_the_whole_process_group` (children gone), `test_declared_outputs_are_copied_into_the_run_folder`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with `subprocess.Popen(argv, start_new_session=True, stdout=PIPE, stderr=STDOUT)`, a reader thread, a per-job event list that SSE handlers tail, cancel as `os.killpg` SIGTERM then SIGKILL after 5 seconds. Cap the in-memory view at 1 MiB and the SSE line length at 8 KiB.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add labctl job runner"`.

### Task 4: VM driver interface, fake-binary test harness and libvirt driver

**Files:**
- Create: `labctl/vms/__init__.py`, `labctl/vms/base.py`, `labctl/vms/libvirt.py`, `labctl/vms/detect.py`, `labctl/tests/fakebin/` (fake `virsh`), `labctl/tests/test_vm_libvirt.py`, `labctl/tests/test_vm_detect.py`

**Interfaces:**
- Produces: `base.VmDriver` protocol with `status(vm) -> VmState`, `start(vm)`, `stop(vm)`, `force_stop(vm)`, `snapshot(vm, name)`, `restore(vm, name)`, `list_snapshots(vm) -> list[str]`, `ip(vm) -> str | None`, `capabilities() -> set[str]`; each returns `VmResult(ok: bool, state: VmState, message: str)` and never raises. `VmState`: `running|stopped|paused|unknown|unsupported|error`. `detect.find_tool(name: str, env_var: str, candidates: list[str]) -> ToolInfo(state: found|not_installed|permission_blocked, path: str | None, detail: str)`. `vms.driver_for(spec: VmSpec) -> VmDriver`. Routes `GET /api/vms`, `POST /api/vms/{name}/{action}`.

- [ ] **Step 1: Write failing tests** using a fake `virsh` shell script placed first via `LABCTL_VIRSH`: `test_status_maps_virsh_states_to_vm_states`, `test_start_on_a_running_vm_reports_ok_without_error`, `test_missing_virsh_reports_not_installed`, `test_virsh_without_permission_reports_permission_blocked` (fake exits 1 with the libvirt "authentication failed" text), `test_vm_name_with_shell_characters_is_passed_as_one_argument`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the interface, `find_tool` (env override, then `shutil.which`, then fixed candidates, distinguishing missing from non-executable), and the libvirt driver (`virsh domstate`, `start`, `shutdown`, `destroy`, `snapshot-create-as`, `snapshot-revert`, `snapshot-list --name`, `domifaddr`). Use the system URI `qemu:///system` unless `LABCTL_LIBVIRT_URI` is set.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add VM driver interface and libvirt driver"`.

### Task 5: VirtualBox and VMware drivers

**Files:**
- Create: `labctl/vms/virtualbox.py`, `labctl/vms/vmware.py`, fake `VBoxManage` and `vmrun` in `labctl/tests/fakebin/`, `labctl/tests/test_vm_virtualbox.py`, `labctl/tests/test_vm_vmware.py`

**Interfaces:**
- Consumes: `VmDriver`, `find_tool`, `VmResult`.
- Produces: `VirtualBoxDriver` (`VBoxManage showvminfo --machinereadable`, `startvm <name> --type headless`, `controlvm acpipowerbutton|poweroff`, `snapshot take|restore|list`, `guestproperty get /VirtualBox/GuestInfo/Net/0/V4/IP`), `VmwareDriver` (`vmrun list`, `start <vmx> nogui`, `stop <vmx> soft|hard`, `snapshot`, `revertToSnapshot`, `listSnapshots`, `getGuestIPAddress`). For VMware `VM_<name>_NAME` holds the `.vmx` path.

- [ ] **Step 1: Write failing tests** for each: `test_status_reports_running_and_stopped`, `test_start_runs_headless`, `test_restore_to_missing_snapshot_returns_an_error_result`, `test_unsupported_operation_is_listed_outside_capabilities`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** both drivers against the interface; parse `showvminfo` `VMState="running"` style lines and `vmrun list` output.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add VirtualBox and VMware drivers"`.

### Task 6: Raw QEMU driver

**Files:**
- Create: `labctl/vms/qemu.py`, `labctl/tests/test_vm_qemu.py`, `labctl/tests/fixtures/fake_qemu.py` (a program that writes a pidfile and listens on a Unix QMP socket)

**Interfaces:**
- Consumes: `QemuSpec`, `VmDriver`.
- Produces: `QemuDriver` where `start` launches `QemuSpec.cmd` split with `shlex.split`, detached, and waits up to 10 seconds for the pidfile; `status` reads the pidfile and checks `/proc/<pid>`; `stop` sends QMP `system_powerdown`; `force_stop` SIGKILL after QMP `quit`; `snapshot` and `restore` send QMP `savevm` and `loadvm` via `human-monitor-command`; `ip` is unsupported.

- [ ] **Step 1: Write failing tests** against the fake: `test_start_creates_pidfile_and_reports_running`, `test_stale_pidfile_reports_stopped`, `test_stop_sends_powerdown_over_qmp`, `test_force_stop_ends_a_process_ignoring_qmp`, `test_launch_spec_with_unbalanced_quote_is_a_misconfiguration_not_a_crash`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** The QMP client does the `qmp_capabilities` handshake and reads bounded replies. The pidfile is never trusted without checking `/proc/<pid>/cmdline` contains `qemu`.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add raw QEMU driver"`.

### Task 7: Setup page backend and `lab.conf` editor

**Files:**
- Create: `labctl/setup.py`, `labctl/tests/test_setup.py`
- Modify: `labctl/app.py`

**Interfaces:**
- Consumes: `find_tool`, `parse_lab_conf`, `vm_specs`.
- Produces: `setup.tool_report() -> list[ToolInfo]` (virsh, VBoxManage, vmrun, qemu-system-x86_64, ssh, rsync), `setup.validate_conf(values: dict[str, str]) -> list[ConfError]`, `setup.write_conf(path: Path, values: dict[str, str]) -> None` (atomic temp file plus rename, `O_NOFOLLOW`, keeps comments of the existing file when a key is unchanged), `setup.check_host(spec: VmSpec) -> HostCheck` (`ssh -o BatchMode=yes -o ConnectTimeout=5 <host> true`, argument list). Routes `GET /api/setup`, `PUT /api/setup/conf`, `POST /api/setup/check/{vm}`.

- [ ] **Step 1: Write failing tests.** `test_write_conf_refuses_a_symlink_target`, `test_write_conf_is_atomic_when_the_write_fails_midway`, `test_validate_conf_flags_a_vm_with_no_driver`, `test_validate_conf_rejects_values_with_newlines`, `test_tool_report_lists_each_tool_state_separately`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** The route returns each section independently so one failing section does not fail the response.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add labctl setup report and config editor"`.

### Task 8: Results readers

**Files:**
- Create: `labctl/results.py`, `labctl/tests/test_results.py`
- Modify: `labctl/app.py`

**Interfaces:**
- Consumes: `JobManager.list_runs`.
- Produces: `results.read_csv(path: Path, max_rows: int = 500, max_bytes: int = 2_000_000, max_field: int = 200) -> CsvView(columns, rows, skipped_rows: int, truncated: bool)`, `results.column_summary(view) -> dict[str, ColStats]` (count, min, max, mean for numeric columns), `results.compare(a: CsvView, b: CsvView) -> list[ColDelta]`. Routes `GET /api/runs/{id}/files`, `GET /api/runs/{id}/files/{name}` (rejects path traversal and symlinks), `GET /api/compare?a=&b=&file=`.

- [ ] **Step 1: Write failing tests.** `test_read_csv_skips_malformed_rows_and_counts_them`, `test_read_csv_clips_an_enormous_field`, `test_read_csv_stops_at_the_byte_cap_and_marks_truncated`, `test_file_route_rejects_dot_dot_and_symlinks`, `test_compare_reports_mean_difference_per_shared_column`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** with the `csv` module in streaming mode (no pandas load of unbounded data).
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `git commit -m "Add labctl results readers"`.

### Task 9: Front end pages

**Files:**
- Create: `labctl/static/index.html`, `labctl/static/app.js`, `labctl/static/style.css`, `labctl/tests/test_static.py`

**Interfaces:**
- Consumes: every route above.
- Produces: five views (Setup, VMs, Scripts, Run, Results) in one page with hash routing. Forms are generated from `GET /api/scripts` param definitions. A `dangerous` entry needs a confirm dialog. The Run view tails `/api/jobs/{id}/events`. Charts are drawn with inline SVG written in `app.js` (bars for column means, a line for a numeric column over rows), so no chart library is added. All lab text goes in through `textContent`.

- [ ] **Step 1: Write failing tests.** `test_index_is_served_with_a_valid_token`, `test_static_files_are_not_served_without_a_token`, `test_app_js_never_assigns_innerhtml_from_lab_data` (greps `app.js` for `innerHTML`).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Build the pages.** The token from the URL query is kept in `sessionStorage` (wrapped in try/catch) and sent as `X-Labctl-Token`.
- [ ] **Step 4: Run tests, then start the app with `scripts/labctl.sh` and use every page in a browser:** run `ok` fixture through the Scripts page, watch live logs, cancel one job, start and stop a VM on each backend available locally (`virsh`, `VBoxManage`, `vmrun` and `qemu-system-x86_64` are all installed on this machine), open a CSV in Results.
- [ ] **Step 5: Commit** `git commit -m "Add labctl front end"`.

### Task 10: Docs, changelog and final verification

**Files:**
- Create: `docs/labctl.md`
- Modify: `README.md` (short section and link), `CHANGELOG.md` (Keep a Changelog entry), `lab/lab.conf.example` (VM keys), `lab/README.md` (link), `docs/roadmap.md` (entry)

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write `docs/labctl.md`:** what it is, the start command, the token, the manifest format, how to add a script, the marker grammar, the VM config keys per backend, and a plain statement of which backends were verified on which machine.
- [ ] **Step 2: Update `lab/lab.conf.example`** with a commented VM block for each of the four drivers.
- [ ] **Step 3: Run the full labctl suite** `python -I -m pytest labctl/tests -q`. Expected: all pass.
- [ ] **Step 4: Grep new files for forbidden punctuation:** `grep -rnE '—|--|---' labctl docs/labctl.md` and confirm only legitimate shell flags in `labctl.sh` and `manifest.yaml` remain; rewrite any in prose.
- [ ] **Step 5: Commit** `git commit -m "Document labctl"`.
