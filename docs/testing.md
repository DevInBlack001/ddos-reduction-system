# Testing

Everything runs in seconds and none of it needs a live network.

## Everything At Once

```bash
scripts/test.sh
```

Runs the Rust suite, the Python suite, and the eBPF build check, reporting each
separately so a failure says which one. A suite whose toolchain is missing is
skipped rather than failed, since not every contributor can build eBPF. It
exits non zero if anything fails, or if everything was skipped.

Individual components:

```bash
scripts/test.sh stage1
scripts/test.sh stage2
scripts/test.sh ebpf
```

## Stage 1

```bash
cd stage1
cargo test
```

178 tests across the online variance accumulator, the V16 flow state table and its slot hashing, receive path loss, the smoothed rate, entropy,
IPC serialisation, baseline persistence, victim target and exclusion
matching, the kernel backend's address
handling, the analysis loop, and the relative rate sigma floor
(`--rate-sigma-floor-ratio`, V9).

Building needs libpcap headers, `libpcap-dev` on Debian and Ubuntu or
`libpcap-devel` on Fedora and RHEL. Running the tests does not need capture
rights.

The pure maths modules can be tested with no libpcap present at all:

```bash
rustc --edition 2021 --test src/welford.rs -o /tmp/t && /tmp/t
rustc --edition 2021 --test src/ewma.rs    -o /tmp/t && /tmp/t
rustc --edition 2021 --test src/entropy.rs -o /tmp/t && /tmp/t
```

The golden vector `[4, 7, 13, 16]` giving mean 10.0 and variance 30.0 is
verified on every run.

## Stage 2

```bash
cd stage2
python3 -m unittest discover -s tests -t tests -q
```

1321 tests across the model registry, retrain trigger and training merge ledger
(`test_model_registry.py`, `test_training_ledger.py`), storage, configuration, request models, the database schema,
the interface readings and their API (`test_interface_readings.py`), the system sampler (`test_system_sampler.py`),
the audit writers, enforcement, authentication, the three capture CSV writers
(Anomalous, cold start, and DDoS), the Auto Label review queue and its paging,
the deterministic safety overrides, IPC peer verification, the latency summary
log, the live benchmark's analysis functions
(`scripts/analyze_live_benchmark.py`, exercised from `test_analyze_live_benchmark.py`, including the latency probe and limit ladder figures),
the repeated session summary (`scripts/summarize_backend_sessions.py`, from `test_summarize_backend_sessions.py`),
the benchmark PDF report and its backfill (`scripts/make_benchmark_report.py`, from `test_make_benchmark_report.py`,
which builds small fixture session folders of full, partial, empty and repeated data and asserts that a PDF is written and that
missing sections degrade; it needs WeasyPrint and skips the rendering tests without it),
the benchmark helper's input checks and rollback
(`test_benchmark_mode_switch.py`, which also checks the limit ladder generator and latency probe inputs, and runs the shell scripts against stubbed
`systemctl`, `journalctl` and `ipset`), the terminal presenter (`test_present.py`), the model loader's ownership checks
(in `test_storage.py`), the capture lock handling and batch scoring in `auto_label.py`, the
victim scoped flow loader, the tree depth rule, the portable feature set (`test_portable_features.py`), `scripts/label_from_benchmark.py`, the installers' argument checks
(`test_install_scripts.py`, which runs `install.sh` and `update.sh` without root
and so reaches only the argument checks that come before the root check),
the playbook engine (`test_playbooks.py`: each trigger type, both
`trigger_mode` settings, run lifecycle, and each stage type's action with
`enforcement.py`/`alerts.py`/`report_pdf.py` calls mocked), its HTTP surface
(`test_playbooks_api.py`: CRUD, scope and definition validation, run
history, and report listing including path-traversal and symlink-refusal
cases), and the incident report's playbook timeline and per-source detail
sections (`test_report_data.py`). See [Playbooks](playbooks.md) for what
these exercise. Alert channel filtering, each channel's success/failure
paths, and credential redaction from both the config API and a raised
exception (`test_alerts.py`). See [Alerts](alerts.md).

The benchmark's shell scripts are covered only where they take input: the
helper's validation, the tuning file rewrite and restore, the delete scope, and
the driver's config checks. The driver's variant rotation and attack type sweep
were exercised with stubbed `ssh`, `scp` and `sleep`, and the analysis against a
synthetic two backend session. `benchmark_system_sampler.sh` has no tests. All
of it needs a run in the simulated lab environment to count as verified.

Written against the standard library's `unittest`. Keep it that way: the suite
runs anywhere the service runs, with no extra dependency to install.

`httpx` is not a runtime dependency. `stage2/requirements-dev.txt` pins it, and
without it `fastapi.testclient` is unavailable, so `test_security_headers.py`
skips. The auth routes are
plain functions and are called directly with a stand in request object, and the
async middleware is driven through a small helper.

## eBPF

```bash
scripts/build-ebpf.sh
```

There is no unit test framework for BPF bytecode. What can be checked without a
kernel to load into is that the object builds and that every program and map
made it in, which is what the script verifies before installing the object.

Building needs three things, and the script names whichever is missing:

| Requirement | Why |
|-|-|
| nightly toolchain | aya-ebpf needs `build-std`, which is nightly only |
| `rust-src` on nightly | `build-std` compiles core from source |
| `bpf-linker` | Links the BPF object |
| LLVM | What bpf-linker links against |

`scripts/install.sh` sets all of this up. No version is pinned anywhere: it
finds the newest LLVM on the machine and picks a bpf-linker that builds against
it, because which LLVM you have is your distribution's decision, not this
project's.

That matters because the two move together. bpf-linker releases from 0.11 call
an interface introduced in LLVM 20, so on a distribution still shipping LLVM 19
they fail at link time with an undefined symbol. The installer tries candidates
in an order chosen from the detected LLVM and keeps the first that builds,
rather than asserting a compatibility table that would age badly.

Doing it by hand, if you prefer:

```bash
rustup toolchain install nightly --component rust-src
LLVM_PREFIX=$(llvm-config --prefix) PATH="$(llvm-config --bindir):$PATH" \
    cargo install bpf-linker
```

If that fails on an undefined LLVM symbol, add `--version "^0.9"`. Note that
bpf-linker reads `LLVM_PREFIX` and wants `llvm-config` on `PATH`; it does not
use the `LLVM_SYS_*_PREFIX` variable that llvm-sys documents.

The eBPF backend is optional. A machine without any of this still builds and
runs Stage 1 on the libpcap backend, and `install.sh` treats it as best effort
for that reason.

**Compiling is not the same as loading.** The kernel verifier checks the
program when it is attached, on a host with a real interface, and can reject
something that built cleanly. Bounds proofs, map access patterns, and
instruction limits are all verifier concerns that the compiler does not catch.
Treat a successful build as necessary, not sufficient.

## Conventions

Described in `stage2/tests/_support.py`, and enforced by review.

**Never touch the host.** Enforcement tests replace `subprocess.run` with a
recorder and assert on the firewall command arguments (`nft`, `iptables`,
`ipset`, `firewall-cmd`, `busctl`) that would have been executed. A test that
edits the real firewall is a bug in the test.

**Redirect every path.** Stage 2 modules read paths from module level
attributes on `config`. Tests point those at temporary files and restore them
afterwards, so tests stay order independent.

**Build databases from the real schema.** The helper applies the same
definition the running system uses. It once carried its own copy, which is how
a constraint mismatch between two modules reached a release without a test
failing.

**Use documentation addresses.** No address belonging to a real network appears
in a test.

| Range | Role |
|-|-|
| `192.0.2.x` | Protected hosts |
| `198.51.100.x` | Traffic sources |
| `203.0.113.x` | Dashboard clients |
| `2001:db8::/32` | IPv6 |

Interfaces are `eth0`, `eth1`, and `br0`.

**Name tests as sentences** describing the behaviour.
`test_a_whitelisted_ip_is_never_blocked` is the model.

## Running It By Hand

Some things only show up on a live interface: the verifier accepting the eBPF
programs, XDP attaching in driver mode rather than the generic fallback,
whether the maps fill under a flood, and how the two backends compare on the
same traffic. None of that is reachable from a test suite.

```bash
sudo bash scripts/run.sh
```

It prompts for the interface, the protected hosts, the capture backend, `k`,
the log level, and whether to start Stage 2, offering a default for each.
`--defaults` accepts all of them without asking, and every prompt has a
matching flag if you would rather pass it.

Stage 2 is optional because Stage 1 retries the IPC socket and keeps analysing
without it. A sensor only run is what you want when comparing backends or
collecting calibration samples, since nothing is classified or enforced and
the windows are still logged.

Two things to set up for a backend comparison. Raise the log level to
`info,ddos_stage1::analysis=debug` so the per window lines are recorded, and
give each run its own `--baseline-path` so neither inherits the other's
baseline. Without the second, both backends restore the same figures and agree
for a reason that has nothing to do with either.

## What Tests Cannot Cover

Some things need a running gateway. A change touching any of them should say in
the pull request what was verified and how:

- Packet capture against a live interface
- Firewall rules, sets and the XDP map actually taking effect, for each backend.
  `stage2/firewall_selftest.py` checks one backend end to end on the gateway
  (block, rate cap, recovery after a lost hook, release, victim limit), plus
  latency, switching, the loss of one backend and several backends together.
  `scripts/validate_firewall_backends.sh` runs the same flood against each
  backend and compares them
- Detection and service outcomes on the live lab, each a committed script with its
  pass limits in the header, run per capture backend: `scripts/validate_empty_windows.sh`
  (idle, cold start and trickle windows must not steer the entropy baseline, and the
  fix must not cost recall), `scripts/validate_ttl_crowd.sh` (a crowd whose clients each
  keep their own TTL must not be called a DDoS), `scripts/validate_flash_crowd_service.sh`
  (enforcement during a Flash Crowd must not harm legitimate clients),
  `scripts/validate_loss_correlation.sh` (capture loss against rate correction,
  quarantine and detection), `scripts/validate_v15_isolation.sh --legit-mix` (isolation
  across interfaces under steady, bursty, sparse and NAT heavy legitimate traffic) and
  `scripts/validate_v16_flow_state.sh` (the connection and flow state readings against held connections, single UDP packets, a SYN trickle and long lived Normal clients, with the two backends compared) and
  `scripts/benchmark_repeat_sessions.sh` (repeated benchmark sessions on shared floors)
- Detection and enforcement on recorded traffic: `scripts/replay_pcap_phases.sh <run folder>
  [phases]` plays the packets a benchmark run recorded (`RECORD_PCAP=1`) back into the
  gateway with the recorded timing. `scripts/pcap_slice.py` cuts each phase out of the
  recording by interface and time span, and `scripts/replay_compare.py` compares Stage 2's
  DDoS verdicts and blocks with the recorded run. A phase passes when its verdict count is
  within `REPLAY_TOLERANCE` (default 0.35, floor `REPLAY_FLOOR` of 5) of the recorded count,
  a block happened wherever the recorded run blocked and none happened where it did not.
  A phase fails on a missing or unexpected block, a `tcpreplay` error or a damaged
  recording, and a failed warm-up replay stops the run. It also compares when the verdicts
  fell: both runs are cut into windows of `REPLAY_WINDOW_S` seconds (default 10) from the
  start of the phase, and at least `REPLAY_WINDOW_MATCH` (default 0.7) of each run's
  flagged windows must have a flagged window in the other run in the same or a
  neighbouring window (`replay_compare.py --windows`). Only the gateway has to run, so it checks detection and enforcement
  and says nothing about delay, probe loss, throughput or the client view. The logic of
  the slicer and the comparator is unit tested in `test_pcap_replay_tools.py` (span
  cutting, rotated and compressed files, truncated and corrupt recordings, and the pass
  and fail cases above). Two more test files cover the benchmark's firewall handling:
  `test_benchmark_firewall_selection.py` (selecting `all`, saving and restoring the
  gateway's own choice, refusing unsafe names) and
  `test_benchmark_mode_switch_snapshot.py` (the nftables and XDP drop counters in a phase
  snapshot).
- The dashboard rendering generated traffic
- Alert delivery to Discord or email
- Classification accuracy on networks beyond the simulated lab environment
