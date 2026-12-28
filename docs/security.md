# Security

Beyond the statistical poisoning defences in [detection.md](detection.md), this
covers what an attacker or a misconfigured deployment could target directly.

To report a vulnerability, see [SECURITY.md](../SECURITY.md). Not the issue
tracker.

## Threat Model

Stage 1 runs as a dedicated unprivileged account with only the capability
needed for raw capture. Stage 2 runs as root because it drives the host
firewall (nftables, iptables, ipset, firewalld or ufw) and pins the sensor's XDP
block map.

Files holding credentials or secrets are owner only. That protects against
other local accounts, not against root. Since Stage 2 already runs as root,
pre existing root on the sensor host is outside the model; unprivileged local
access is inside it.

**Root never executes code from the working copy.** `install.sh` and
`update.sh` copy Stage 2's source and build its virtual environment into
`/opt/flod/stage2`, root owned, not writable by whichever account ran `git
clone`. Every model file, database, and JSON config a root process reads
lives in `/var/lib/flod`, also root owned, never beside the source. Without
this, an unprivileged account able to write to the checkout, its own
account, or anything with access to it, could plant code or a model that
root would load on the next restart, update, or training run. The
working copy is a source, copied from, from install time onward; only
`scripts/run.sh`, development and demonstrations, and a developer's own
virtual environment (see `CONTRIBUTING.md`) still run directly from it,
deliberately: neither crosses a privilege boundary, since the operator
only ever runs them as themselves.

The same held only partly for Stage 1's own build: `install.sh` and
`update.sh` used to run `cargo build`, `rustup`, and the eBPF build
directly as root, against this same checkout. `cargo build` runs
arbitrary `build.rs` and proc-macro code from every dependency in the
tree, not only this repository's own source, so this was a sharper edge
than it first looks, not merely a theoretical one. `scripts/build-stage1.sh`
now does all of that as the account that ran git clone (`sudo -u`),
never as root; root's own job in both scripts starts only once that
script has exited and left a binary and, best effort, an eBPF object on
disk to install.

The code-copy loop in `install.sh` and `update.sh` refuses a symlink at
any of the paths it copies from, rather than only checking that the path
resolves to a regular file. `-f` alone follows a symlink, so a checkout a
non-root account can write to could point a filename `install.sh` expects
at an arbitrary root-readable file elsewhere on disk, and root's own copy
step would read through it and place the contents in the world-readable
runtime directory.

Model files are the one exception to the state migration folding an
existing checkout-rooted install's data into `/var/lib/flod`
automatically. `joblib.load()` deserialises with `pickle`, which can
execute arbitrary code as the loading process, root here, so a
`.joblib` sitting in a location the checkout account can write to is not
promoted automatically the way the database and JSON config are.
Upgrading a pre-existing install with real models on disk needs `sudo
scripts/train.sh` to retrain them directly into `/var/lib/flod`, or a
manual, verified copy as root.

The published starting models are signed. `fetch_models.sh` installs a release
only when its `SHA256SUMS` carries a valid ed25519 signature from the key pinned
in `scripts/models_allowed_signers`, checked with `ssh-keygen -Y verify`, and
every file matches a checksum in that list. Replacing release assets on GitHub
does not produce a valid signature, so it cannot get a model onto a host. The
private signing key must stay off the gateways and off GitHub. The pinned key's
fingerprint is `SHA256:xJ6fcQ/49S2KLg41w7Y59baPvdmZ4EbuM1vzjDcQaZI`; compare it
with `ssh-keygen -l -f <(grep -v '^#' scripts/models_allowed_signers | cut -d' ' -f2-)`.
`FLOD_ALLOW_UNSIGNED_MODELS=1` overrides the check and leaves only the
checksums, which catch a corrupt download and nothing else. Models trained on the
host itself are not signed: they are written by a root process into a root
owned directory, which the ownership checks on load already cover.

Every promoted model also records its SHA-256 in `<model>.meta.json`, and
Stage 2 checks the bytes it read against that checksum before unpickling them.
The check reads the file once from the open descriptor and loads those same
bytes, so the file cannot change between the check and the load. A mismatch
raises `ModelIntegrityError` and the model is not loaded. `rollback` updates the
recorded checksum to the restored file. A model with no recorded checksum (one
saved before this check existed) still loads, with a warning in the log.
`scripts/validate_model_integrity.sh` runs the cases. The metadata sits in the
same root owned directory as the model, so this catches corruption and a swap
by a process that cannot also rewrite the metadata, and it does not stand in for
the ownership checks.

Every promote and rollback also updates `models.manifest.json` in the state
directory, which lists each model file with its SHA-256, feature set and
training time, written atomically. Stage 2 checks a model's hash against its
manifest entry at load as well, so a model swapped together with its own
`.meta.json` is still refused with `ModelIntegrityError`. With no manifest, or
no entry for the model, it loads with a warning. `scripts/verify_models.sh
--manifest <state dir>` compares the deployed random forest, gradient boosting
and isolation forest files with the manifest in one step. The manifest sits in
the same directory as the models, so it raises the bar for a partial swap and
does not stand in for the ownership checks or the release signature. The format still unpickles; a format that cannot run code
on load stays on the [roadmap](roadmap.md).

## Transport and Authentication

The console serves over HTTPS when a certificate is present, and the installer
generates a self signed one. Without a certificate, Stage 2 refuses to start
rather than silently serving the login form, the session cookie, and every
block or unblock call in cleartext on `0.0.0.0`: an administrative control
plane defaulting to unencrypted is a real exposure, not a convenience worth
defaulting to. Setting `FLOD_ALLOW_INSECURE_HTTP=1` opts back into the plain
HTTP fallback explicitly, for a trusted lab network or local testing.

![The dashboard's login page, served over HTTPS by default](images/dashboard-login.png)

The session cookie is marked secure only when TLS is actually configured. A
secure cookie is never sent over plain HTTP, so setting it unconditionally
would lock out every deployment without a certificate.

Passwords are hashed with bcrypt, replacing a single unsalted round of SHA-256.
There is no default credential anywhere in the code. If the setup script was
never run, startup logs a warning and no login is possible. The same minimum
password strength enforced on every other account applies to the first
administrator account, not only ones created afterward.

Login attempts are throttled per client address, five failures in five minutes
followed by a lockout, to slow online brute forcing. The current password
re-entry that account management requires is throttled the same way, keyed by
the caller's own username: an authenticated session must not be able to guess
its own account's password without bound.

Sessions expire after ten minutes of inactivity. The cookie's own expiry
slides with that activity too, refreshed on every authenticated request, so an
actively used session is not logged out by a fixed client side timer while the
server side session is still current.

## Input Validation and Output Encoding

Every address shaped field accepted from the dashboard is validated with
Python's `ipaddress` module before it can reach a firewall backend or be stored.
Without this a CIDR string would be silently expanded by ipset into every host in
the range rather than the single address intended.

Dashboard pages that render server supplied strings escape them through shared
helpers. These were previously interpolated raw, a stored scripting path that
could run arbitrary code in an authenticated session. Since the session cookie
is HTTP only, script injection was the more dangerous path in, not the less:
injected code can call any endpoint same origin regardless of whether it can
read the cookie.

CSV export neutralises spreadsheet formula injection and uses proper quoting
rather than manual string formatting.

## Process and Filesystem Isolation

The IPC socket, the active flows telemetry, and the training label switch all
live in a root owned directory shared through a dedicated group, rather than a
world writable temporary directory.

Previously any local account could race to bind the socket path ahead of Stage
2, for instance during a restart, and either receive live telemetry or inject
fabricated windows straight into the enforcement pipeline.

The socket is created under a `0177` umask, so it never exists with a wider
mode than `0600`, and gets its group and `0660` only after the group is set.
A window with a NaN, an infinity or a value above `1e15` is dropped with a
rate limited log line before any classifier sees it. Stage 1 pins no BPF maps,
so they are reachable only through the sensor process and accounts holding
`CAP_BPF`.

The Stage 2 unit runs as root to manage the host firewall's sets and rules, and is
sandboxed: no new privileges, a private `/tmp`, `/usr`, `/boot` and `/etc`
read only, no kernel module loading, and only the UNIX, IP and netlink address
families. Its capabilities are limited to `CAP_NET_ADMIN`, `CAP_NET_RAW`,
`CAP_CHOWN`, `CAP_FOWNER` and `CAP_DAC_OVERRIDE`. The dashboard listens on all
interfaces unless `FLOD_BIND_HOST` names one address.

**The socket's permission bits are the primary control, and every accepted
connection's UID is checked against who is expected to be on the other
end besides.** `SO_PEERCRED` reports the kernel verified real UID of the
connecting process, root, or the de-rooted Stage 1 service account, not
something a connecting process can claim to be. This is defence in depth
on top of an already sound control: the socket's mode and group already
determine who can connect at all, `SO_PEERCRED` catches the case where
that boundary is somehow broader than intended, group membership drifting,
a permission bug, rather than being the only thing standing between an
unexpected local account and the enforcement pipeline.

The database, the whitelist, the target list, and the saved configuration are
all owner only, in `/var/lib/flod`, not beside the source. They were
previously world readable, letting any local account read credentials or
enforcement thresholds off disk.

Every JSON config write goes through a temp file in the same directory
followed by an atomic rename, so a reader never observes a half written
file and a crash mid write leaves the previous complete file in place
rather than a truncated one. Reads refuse to follow a symlink planted at
the path (`O_NOFOLLOW`), and creating a missing file for the first time
uses `O_CREAT|O_EXCL` rather than a separate existence check, closing the
race between the two.

The database permission is set before write ahead logging is enabled. SQLite
gives the sidecar files the mode the database has when it creates them, and
those files hold recently written pages including user rows.

**V8's `stage2/auto_label.py` is a periodic job, not a service.** It runs
under `ddos-stage2-auto-label.timer`, root, once an hour by default, rather
than as a thread inside the long running Stage 2 process or anything
network facing. It reads and rewrites the same root owned capture files
under `FLOD_STATE_DIR` that Stage 2 itself already owns
(`pretraining_capture.csv`, `anomalous_capture.csv`, `ddos_capture.csv`,
and the staged `auto_labeled_capture.csv`), through the same atomic rewrite as every
other JSON config write in this section (`storage._atomic_write`, a temp
file in the same directory then an atomic rename). It opens no new
network surface and accepts no external input of its own; the only data
it acts on is what this project already captured.

Concurrent access between the periodic labeling job and the live service is
safe: `ipc_receiver.py` and `auto_label.py` coordinate via `fcntl.flock` on
sibling `.lock` files, so writes from the service cannot land on the old
inode while the job is rewriting. Both capture files are bounded to prevent
unbounded growth on long running deployments: writes from `ipc_receiver.py`
are dropped when the file size exceeds `PRETRAINING_MAX_BYTES` (default ~50MB,
operator configurable), and `auto_label.py` trims to `AUTO_LABEL_MAX_QUEUE_ROWS`
on each run. The systemd timer unit and service isolate the job's resource use:
the job runs at low priority (`Nice=10`, `CPUWeight=20`, `IOSchedulingClass=idle`)
with jittered start time (`RandomizedDelaySec=5m`), so it cannot contend with
live enforcement if the system is busy during a real flood.

**`ddos-stage2-retrain.timer` follows the same pattern.** Opt-in only,
installed when `--training-csv` is given to `install.sh` or `update.sh`,
never against a guessed or default path. It runs as root under the same
`Nice`/`CPUWeight`/`IOSchedulingClass` throttling as the labeling timer,
and its `ExecStart` resolves the given CSV path to an absolute path before
baking it into the unit, so a relative path typed at install time cannot
silently break once the working directory changes. It retrains all three
models, the RandomForest, the Isolation Forest, and the second model,
against the same CSV: see [training.md](training.md#periodic-retraining)
for why the Isolation Forest is included even though it does not depend
on the freshness safeguard the RF and second model retrain for.

**The dashboard's Merge and Discard buttons write to the filesystem too,
through the same session-gated middleware every other authenticated
route uses, no separate check needed.** Both reuse `auto_label.py`'s own
`_read_rows`/`_rewrite_csv` helpers, the same symlink-refusing, atomic
rewrite every other capture-file write in this project already goes
through, rather than a new, separately-reviewed write path. Merge is
refused outright, at the API layer, while `TRAINING_CSV_PATH` is unset;
nothing ever writes to a guessed location. The review endpoint that feeds
the page returns at most 500 rows per request (`offset` and `limit`, the
limit capped and a negative offset refused), so the size of a staged queue
does not set the size of a response.

**The live benchmark scripts change the gateway's configuration, and they are
for the simulated lab environment only.** `scripts/benchmark_live.sh` runs on
an operator's workstation and reaches the gateway over SSH as root, using the
key named in its config file. It copies `benchmark_mode_switch.sh` and
`benchmark_system_sampler.sh` to a root only directory on the gateway and runs
them there. The mode switch rewrites `/etc/ddos_stage1/tuning.env` (keeping a
byte for byte backup beside it and restoring it at the end), empties every
enforcement backend's blocks and caps through `firewall_cli.py` (the two ddos
ipsets when that is not installed), restarts both services, and deletes the run's
own baseline file, named in a validated path under `BASELINE_DIR`. The driver
holds a lock so a second copy cannot run against the same gateway. It reads firewall counters and `/proc`
and `/sys` files. The generator commands in the config file run as root on the
generator machines. Do not point the script at a gateway that protects traffic
you care about, and keep the config file (and its key paths) out of the
repository, which `.gitignore` already does for `scripts/*.env`.

An independent review on 2026-09-19 (Copilot) raised the shell handling in
these scripts. The generator start and stop commands are shell you wrote, and
the config file is sourced as shell, so it is trusted input and stays out of
reach of anyone else. Three things were tightened. Every other config value
that reaches a command line on the gateway (unit and ipset names, interfaces,
paths, durations, variant names) is checked against a strict pattern, both when
the config is read and again inside the helper, so a space or a wildcard in a
path cannot add a sensor flag such as `--bpf-object` or widen a delete. The
rollback deletes only files named `flod_benchmark_*.json` inside the one
directory it is given and no longer takes a glob. And the helper, the sampler
and their output files live in a root only 700 directory
(`/root/.flod_benchmark`) that the script re-checks each time, and no longer
sit at predictable paths in `/tmp`, where another account could swap a file
between the copy and the run. Output paths that are symlinks are refused.
Regression tests cover each of these.

A second review at 09:54 UTC the same day found four more things, all fixed.
Model files are now loaded through `storage.load_trusted_model`, which opens the
file without following a symlink and refuses it, or its directory, unless it is
owned by root with no group or other write bit when Stage 2 runs as root (owned
by the operator with no world write bit when run by hand). It checks the open
descriptor, so the file cannot be swapped between the check and the load, and a
refused model leaves the service in its existing passive mode. The benchmark
helper checks the tuning path itself: the directory must belong to the account
running it and be closed to group and others, and the tuning file, its backup
and the marker files must not be symlinks. `install.sh` and `update.sh` accept
a `--training-csv` path only if it is made of letters, digits and `_ . / + @ = , : -`
(it is written into a root run systemd unit as an `Environment` line and a
`bash -c` command), and `install.sh` checks the interface name, address lists
and tuning numbers that go into the sensor unit's `ExecStart` after the flags
and again after the prompts. The benchmark driver refuses a config file that is
owned by another account or writable by everyone, since it sources that file.

A follow-up review at 13:16 UTC found no critical or high issue and left two
residual risks, both accepted. Model files are still unpickled, so a trusted
model artifact that is replaced by someone who already controls the root owned
directory would run code. The ownership and permission checks close the path
for everyone else, and a stronger answer (a signed model or a format that does
not execute code on load) is a change to consider if the threat model ever has
to cover a compromised trusted artifact. And the benchmark config is sourced as
shell by design, so its access stays restricted to trusted operators.

The calibration step copies `scripts/calibrate.py` into the same private
directory and runs it as root on the gateway. It only measures, so it cannot
write `tuning.env`. When floors are applied, the helper accepts only the exact
shape `--rate-sigma-floor N [--entropy-sigma-floor N] [--entropy-sigma-ceiling N]`
and appends it to the existing tuning line, so no other flag can reach the
sensor that way. The rollback removes the debug logging drop-in that an
interrupted calibration can leave behind, unless it existed before the
benchmark.

## Request Handling

A request body cap is checked from the declared length before the body is read,
and applies to every endpoint rather than only the export that motivated it.

Every response carries `X-Content-Type-Options: nosniff`, `X-Frame-Options:
DENY`, `Referrer-Policy: no-referrer` and a `Content-Security-Policy` that
forbids framing, plugins and a changed base URL. The policy sets no script or
style source rule, because the dashboard pages use inline scripts and styles.

A POST, PUT, DELETE or PATCH on an authenticated session must carry an `Origin`
or `Referer` header naming the dashboard's own host, or the custom header
`X-FLOD-Request`. Anything else gets a 403, as a second layer behind the
`SameSite=Lax` session cookie. The login form is exempt, since it has no
session yet and its own lockout.

Sessions end at an absolute lifetime of 12 hours (`FLOD_SESSION_MAX_AGE_SECS`)
as well as at the 10 minute idle timeout, so activity cannot keep one alive
indefinitely.

Error responses carry a short generic message. The exception text goes to the
server log only, and the alert test endpoint reports `failed, see the server
log` rather than the delivery error.

Alert targets are screened at save time and again at send time. A webhook must
use https, and a webhook or SMTP host must resolve only to public addresses
(loopback, link local, private, reserved and cloud metadata addresses are
refused). `FLOD_ALLOW_PRIVATE_ALERT_TARGETS=1` permits private targets for a
lab receiver; https is still required. The send time check happens on the
connection itself: the name is resolved again, every address must be public,
and the connection goes to the address that was checked, so a name that
changes its answer after the save check still cannot reach a private
address. Redirects are checked the same way. When a proxy applies to a
webhook URL, the connection goes to the proxy and the proxy's own rules
apply.

Every manual block and unblock, whitelist, shared address and protected host
change, and every enforcement or alert configuration change writes one line
such as `[AUDIT] user=alice action=block target=198.51.100.9`. A whitelist file
that fails to parse keeps the last good list in memory and logs an error once.

The self signed dashboard certificate is generated by `scripts/install.sh`
with a `subjectAltName` listing the machine's host name, `localhost` and every
IPv4 address it holds, so a browser matches the address in the URL. A
certificate made by an earlier release has none: `install.sh` warns about it
and replaces it when run with `FLOD_REGENERATE_CERT=1` (browsers then ask to
trust the new certificate once).

An error while handling one window no longer ends the sensor connection.
Stage 2 logs it, skips that window and keeps reading, because the frame was
read in full and the stream is still in step. An error while reading a frame
still closes the connection.

PDF export is built entirely from server side state: the logs table, the
metrics history, and the live enforcement lists. It takes no request body and
accepts no client supplied image or chart data, so there is nothing to size
cap or clean up on the way in.

## Account Management

![The dashboard's Users page: existing accounts with per-account actions, and the Add Account / Change Password forms, both of which require the caller's own current password](images/dashboard-users.png)

Creating an account, deleting one, or changing a password all require the
caller to re enter their own current password, verified against the caller's
stored hash rather than the target account's.

A session cookie alone, one that leaked through a brief scripting window or was
left signed in on a shared machine, used to be enough to durably take over
every admin account.

Sessions record their username, so a password change or account deletion
immediately invalidates every other live session for that user rather than
leaving a hijacked session usable until its own timeout.

The "cannot delete the last account" guard and the duplicate username check are
each enforced as a single atomic statement rather than a check followed by an
act. The separate pair left a race where two concurrent deletes could both pass
the check before either committed, leaving zero accounts.

Account deletion takes its parameters as a request body rather than query
parameters. A query string can land in access logs and browser history, which
is the wrong place for a password.

The alerts endpoint does not echo the configured webhook URL back in the clear.
It is a bearer credential: anyone holding it can post to that channel. It is
reduced to a boolean, matching how the stored mail password is handled, and the
dashboard only sends a new value when the operator types one.

A failed delivery is redacted the same way before it reaches a log line or the
test-alert response. A network exception does not necessarily contain the
webhook URL as one contiguous string, so the token is stripped by matching the
path pattern itself rather than the full URL; the SMTP username and password
are stripped as literal substrings.

## Dependency Pinning

`stage2/requirements.txt` pins every dependency to an exact version rather
than a lower bound. `install.sh` and `update.sh` both run `pip install -r
requirements.txt` as root; an unbounded minimum lets a routine update
silently pull in whatever a compromised or malicious release on PyPI
happens to publish next. Bumping a version is a deliberate edit to this
file, tested first, not something that happens automatically underneath
an update.

## Data Handling

Atomic writers (`storage.py`, `playbooks.py`, `hyperparam_cache.py`) create
their temp file with `tempfile.mkstemp` in the target's directory, so a
symlink planted at a predictable `<path>.tmp` name cannot redirect a write.

A training CSV is vetted before `train.py`, `train_isolation_forest.py` or
`retrain_check.py` read it. A symlink, a file owned by an account other than
root or the running user, or (when running as root) a group or world
writable file is refused, and the retrain is skipped with a logged error.

The `logs` table keeps 90 days by default. `FLOD_LOG_RETENTION_DAYS` changes
the period and `0` keeps everything. The purge runs from the periodic
`metrics_history` purge and deletes in batches of 3000 rows, committing
after each, so incident writes are not blocked for long.

`lab/lab.conf` is read as data and accepts only the settings the lab
scripts and `lab/lab.conf.example` use (fixed names plus `<NAME>_HOST`,
`<NAME>_KEY` and `VM_<name>_*`). Any other name, such as `PATH` or
`LD_PRELOAD`, is an error. A host or key value that starts with a dash is
refused, and `ssh` is always called with `--` before the host.

## Resource Bounds

Anything keyed by attacker controlled data needs an explicit bound.

Enforcement settings and playbook numbers are validated on save against
`ENFORCEMENT_BOUNDS` and `PLAYBOOK_BOUNDS` in `stage2/config.py` (a 400 on a
violation, and NaN is refused). The limits are starting points. The CSV log
export is streamed in batches and capped at 100000 rows
(`FLOD_CSV_EXPORT_MAX_ROWS`), newest first. The capacity monitor warns when
`ddos_blocklist` or `ddos_ratelimit` passes 80 percent of its `maxelem`.

The flow map is capped, since its key comes from packet headers and a
randomized source flood would otherwise allocate an entry per packet.

The channel between capture and analysis is bounded, so a slow consumer blocks
the producer rather than growing memory without limit.
