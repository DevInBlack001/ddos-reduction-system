# Classification and Enforcement

**Files:** `stage2/ipc_receiver.py`, `stage2/enforcement.py`, `stage2/config.py`

Every number below is a default. All of them are editable from the dashboard's
firewall page and stored in `enforcement_config.json`, so any block or throttle
can be explained by pointing at a specific inspectable value.

## Classification

A Random Forest scores each window as normal, flash crowd, or attack, using the
transmitted fields plus the three derived ones.

Statistical overrides then run on top of the prediction, so an extreme spike is
never missed because the classifier was unsure.

**The overrides run on every window, including a target's warm-up
period.** Only the RandomForest and Isolation Forest are skipped during
warm-up (see [ipc.md](ipc.md#v7-the-warm-up-flag) for why: both were trained
entirely on converged-baseline data and misread a warm-up window's
unsettled statistics as anomalous). The overrides are threshold checks
against `mean_r`/`sigma_r`/`mean_h`/`sigma_h`, not a trained model, so a
target that has not warmed up yet is not the case that skip exists for.
Gating them on warm-up too used to leave a target fully unenforced, no
blocking, no rate-limiting, no DDoS alert, for its first 200 windows after
every Stage 1 restart, newly added victim, or `--clear-baseline` recovery,
a real, repeatedly reachable gap rather than a one-time startup blip.

**A second model, an Isolation Forest, runs every window alongside the
RandomForest.** It is unsupervised, trained on the full feature set with the
label column unused, and answers a different question: not what class this
window looks like, but whether it looks like anything the training data
contained at all. When the RandomForest calls a window normal or flash crowd
and the Isolation Forest scores it a strong outlier, the window is logged and
surfaced as `Anomalous` instead. This never changes `pred_class`, the value
every tier and override below reads: `Anomalous` overrides only the label
shown to an operator, not the enforcement path. When the RandomForest already
calls a window an attack, the Isolation Forest's opinion is redundant for
enforcement, since the window is already escalated. See
[detection.md](detection.md) for why a second, unsupervised model closes a
gap the RandomForest structurally cannot: an attack shaped differently from
anything in the training set has no guaranteed reason to trip a supervised
classifier, whatever features it is given.

Every flagged window is also appended to `stage2/anomalous_capture.csv` for
a person to review, since `Anomalous` says a window is unfamiliar, not what
it actually is. See [training.md](training.md#reviewing-anomalous-traffic).

**Volumetric suspect**, which reopens the verdict:

```
ewma_rate > mean_r + k_multiplier * sigma_r
```

`k_multiplier` comes from Stage 1 and reflects its live, cooldown adjusted
sensitivity.

**Extreme single source rate**, which forces an attack classification:

```
dominant_rate > min(max(block_rate_floor_pps, mean_r + block_sigma_multiplier * sigma_r), ceiling)
ceiling = max(block_rate_floor_pps, block_rate_ceiling_multiplier * calm_rate)
```

While the sensor has the victim flagged, the bar is also limited to rise by at most
`block_bar_max_rise_ratio` per window above its previous value for the same victim. The calm rate takes only windows
classified Normal that Stage 1 had not flagged (cooldown at zero).

This checks the busiest single source, not aggregate volume. Aggregate volume
cannot separate one attacker producing an extreme rate from many legitimate
sources each producing a normal trickle, because a flash crowd's total scales with
participant count exactly the way an attacker's does. Checking the busiest
source instead means a large legitimate crowd is no longer force classified as an
attack purely because enough people showed up.

**Concentration**, which also forces an attack classification:

```
entropy < mean_h - k_multiplier * sigma_h
  or
dominant_ip_ratio > dominant_ip_ratio_extreme_threshold
```

![The dashboard's Overview during a mixed event: several targets reading Flash Crowd alongside one reading DDoS, distinguished by concentration and dominant source share rather than volume alone](images/dashboard-classification.png)

## The Four Tiers

Evaluated in order. Each works on a per source rate rollup summed across every
flow a given address is using, so splitting traffic across destination ports
does not dodge the thresholds.

**Tier 1, dominant source.** Blocks the busiest source outright when it is both
concentrated and fast enough to clear the live rate boundary.

**Tier 2, per source escalation.** Blocks any individual source clearing the
block threshold on its own, regardless of how concentrated the aggregate looks.
This closes the gap a purely aggregate gate leaves: spreading an attack across
many sources stops helping once each one is still individually far above human
rates.

**Tier 3, soft rate limit.** Any remaining source over the softer floor is
throttled to the configured cap rather than blocked. This is the reversible
tier, for sources that are elevated but ambiguous.

**Tier 4, aggregate fallback.** If a window is classified as an attack but
nothing above matched any individual source, traffic is distributed finely
enough that no single source stands out. Every active flow to that host is
throttled. The flow list comes from the sensor's snapshot, which it rewrites about
every 10 seconds and which covers every protected host. Stage 2 keeps only the
flows to the window's host and ignores a snapshot older than 30 seconds
(`FLOD_FLOWS_MAX_AGE_SECS`), so an earlier phase's flows are never throttled for
the current one.

The progression is deliberate: blocking is only used where attribution is
confident.

All four tiers run exactly as described above regardless of whether any
playbook is configured. See [Playbooks](playbooks.md) for the optional
second layer on top: triggered, timed sequences (escalate a target over
time, fire a scripted alert, generate a report) that add to this
behaviour and never replace or gate it.

**Block hysteresis.** Tiers 1 and 2 additionally require consecutive attack
windows before firing, so one noisy window cannot trigger a block. Tiers 3 and
4 are immediate and ungated, since throttling is already reversible.

Both sets carry an expiry, so enforcement heals on its own if a decision was
wrong.

![The dashboard's Active Flows page: every live connection to a protected host, its own classification and mitigation status, and a manual Block or Whitelist action per source](images/dashboard-active-flows.png)

## Settings

All of the below are editable live from the dashboard's Firewall page,
which also shows active blocks and rate limits as they stand:

![The dashboard's Firewall page: whitelist, shared/NAT addresses, active blocks and active rate limits (each with its own countdown to self-heal when populated), and the editable enforcement thresholds below](images/dashboard-firewall.png)

| Setting | Default | Meaning |
|-|-|-|
| `dominant_ip_ratio_block_threshold` | 0.40 | Concentration needed for the Tier 1 fast path |
| `dominant_ip_ratio_extreme_threshold` | 0.75 | Above this, forced to attack regardless of entropy |
| `block_rate_floor_pps` | 300.0 | Absolute floor under the block threshold |
| `block_rate_ceiling_multiplier` | 20.0 | Ceiling over the block threshold as a multiple of the victim's calm rate (the smoothed rate of its Normal windows), so an attack learned into the baseline cannot lift the bar above every source. 0 uses only the fixed ceiling |
| `block_rate_source_multiplier` | 10.0 | Ceiling over the block bar that follows the victim's busiest source in Normal windows, so crowd traffic cannot lift the bar above real attack sources. 0 turns it off |
| `block_bar_max_rise_ratio` | 1.0 | Most the block bar may rise in one window while the sensor has the target flagged (a factor; 1.0 holds it, it falls at once, and a calm target follows the learned bar freely). A baseline that accepts a flood after a long run of flagged windows would otherwise lift the bar above every source. Values near 1000 switch it off |
| `block_rate_ceiling_pps` | 1000.0 | Fixed ceiling, used until a victim has a calm rate and when the multiplier is 0 |
| `calm_rate_weight` | 0.02 | Weight of each Normal window in the calm rate |
| `calm_rate_update_ratio` | 2.0 | A window above this multiple of the calm rate is not counted as calm |
| `ratelimit_rate_floor_pps` | 50.0 | Absolute floor under the throttle threshold |
| `block_sigma_multiplier` | 10.0 | Sigma multiplier for the per source block bar |
| `block_hysteresis_windows` | 2 | Consecutive attack windows required before blocking |
| `block_duration_seconds` | 3600 | Block lifetime |
| `ratelimit_duration_seconds` | 3600 | Throttle lifetime |
| `ratelimit_hashlimit_pps` | 50 | The enforced packets per second cap |
| `victim_limit_windows` | 3 | Consecutive DDoS windows with no source blocked before the victim limit applies. 0 turns it off |
| `victim_limit_multiplier` | 5.0 | Victim limit as a multiple of the victim's calm rate |
| `victim_limit_floor_pps` | 500.0 | Floor under the victim limit |
| `victim_limit_duration_seconds` | 120 | How long the victim limit stays in force |

The two floors stop a near idle host producing an absurdly low bar. A host
normally receiving two packets per second would otherwise have a learned
baseline that makes ten packets per second look like a flood.

`block_sigma_multiplier` is shared between the Tier 2 threshold and the extreme
rate override, kept as one value so the two cannot drift apart.

Each setting is validated on save against a lower and an upper bound (see
`ENFORCEMENT_BOUNDS` in `stage2/config.py`); a value outside it is a 400. The
durations accept 1 second to 7 days, the floors up to 10 million packets per
second, and the hashlimit cap up to 1 million.

Changing `ratelimit_hashlimit_pps` rewrites the live cap in every active
backend. In the iptables based backends the cap is part of the rule itself and
cannot be edited in place, so the old rule is removed and a new one inserted;
the nftables based backends rewrite their rate chain.

## Firewall Backends

Enforcement goes through a firewall backend. Two lists, both matched on
**source** address and attached to the `INPUT` and `FORWARD` chains:

| List | Action |
|-|-|
| Block list (`ddos_blocklist`) | Unconditional drop |
| Rate list (`ddos_ratelimit`) | One bucket per source address, capped in packets per second |

Every backend offers the same operations: block, rate cap, release, victim
limit, flush and a health check. Detection runs at start.

| Backend | How it enforces | Used when |
|-|-|-|
| `nftables` | Own table `inet flod`, timeout sets, per source meter | nft is present |
| `iptables-nft` | ipset plus the `iptables-nft` binary | iptables is the nf_tables flavour |
| `ipset` | ipset plus legacy iptables (`iptables-legacy` when the system one is nf_tables) | legacy tables exist |
| `firewalld` | Block list is a firewalld ipset bound to the `drop` zone, rate caps and victim limits go to the `inet flod` table | firewalld is running |
| `ufw` | ipset hooked into `ufw-before-input` and `ufw-before-forward` | ufw is active |
| `xdp` | Blocks drop in the sensor's XDP program through a BPF map | the kernel capture backend is running |

`xdp` only blocks and always runs beside another backend that handles rate caps
and victim limits. A block through it never reaches the network stack.

**Choosing.** `firewall_cli.py select auto|all|ask|name,name` (or the Firewalls
card on the dashboard, or `FLOD_FIREWALL`). `auto` picks firewalld when it runs,
then ufw when active, then nftables, iptables-nft and ipset, and adds XDP when
its map exists. `all` uses every usable backend. `ask` prompts the operator and
falls back to `auto` without a terminal, leaving the dashboard to show the
pending choice. An unusable name in a list is dropped with a note.

**Keeping enforcement alive.** A 30 second monitor checks each backend and
rebuilds its hook and entries after a firewall reload, a deleted table, or a
sensor restart that replaced the XDP map. It also warns when a list passes 80
percent of capacity. Each backend keeps a ledger of what it holds and when each
entry expires.

**Switching.** Selecting another backend empties and removes the old one's
entries and hooks before the new one starts.

**Several at once.** One request fans out to every selected backend, and each
address is listed once whatever the number of backends.

**XDP map.** The sensor loads the `BLOCK_V4` map and root pins it at
`/sys/fs/bpf/flod/block_v4` after each sensor start
(`scripts/pin-block-map.sh`, run by the unit's `ExecStartPost`), because the
sensor account cannot reach bpffs. Stage 2 opens the pin with no extra
capability. Each entry holds an expiry in CLOCK_MONOTONIC nanoseconds, and an
expired entry is ignored by the program and cleaned by the monitor.

**Measured in the simulated lab environment** (one block, then 400 blocks in one
call, on the gateway):

| Backend | One block | 400 blocks |
|-|-|-|
| `nftables` | 4 ms | 6 ms |
| `iptables-nft` | 1 ms | 5 ms |
| `ipset` | 1 ms | 5 ms |
| `firewalld` | 37 ms | 55 ms |
| `xdp` | 10 ms | 17 ms |

The firewalld figures are from 2.10.1. In 2.10.0 every block started
`firewall-cmd` twice (about 0.3 s each, mostly Python start up) and measured
454 ms and 485 ms. Entries are now read and changed through firewalld's D-Bus
interface with `busctl` (`getEntries`, `setEntries`, `removeEntry`, about 8 ms a
call), and `firewall-cmd` runs only when a D-Bus call fails or the set holds more
than 20,000 entries. A block is still checked against the set's own listing before
it counts as enforced.

firewalld's ipset has no timeout of its own, so block lifetimes are tracked in
memory. At start up the backend takes over any entry already in the set and gives it
the default 3600 second lifetime, so a block left by an earlier process expires.

`scripts/validate_firewall_backends.sh` runs the same flood against each
backend and compares them. On 27 and 28 Dec 2026 in the simulated lab environment all
six setups passed every check (nftables and iptables-nft were re-run after a
stale rule left by an interrupted run was cleared):

| Backend | First entry after flood start | Lowest egress share at full flood |
|-|-|-|
| `nftables` | 1 s | 0.10 |
| `iptables-nft` | 2 s | 0.09 |
| `ipset` | 1 s | 0.10 |
| `firewalld` | 2 s | 0.10 |
| `nftables` with `xdp` | 2 s | 0.10 |
| `ufw` | 5 s | 0.09 |

The `firewalld` row is the 2.10.0 run. Rerun on 2.10.1 (28 Dec 2026, firewalld alone,
7 of 7 checks): first entry after 2 s, peak 68 entries, lowest egress share 0.06.

Each run checked that only the selected backend enforced, that the firewall's
own listing held entries, that forwarded traffic fell below half, that every
victim limit expired and removed its rule, and that a flush left nothing.
`ufw` runs only when ufw is active on the gateway, so enable it first. `firewall_selftest.py` (run on the gateway) checks
each backend end to end, including recovery from a lost hook, switching, the
loss of one backend while another stays active, and several backends at once.

## Whitelist

Addresses on the whitelist are never blocked and never throttled, at any tier.
The check happens before any kernel call, so a whitelisted address produces no
enforcement and no incident record. Entries may be single addresses or ranges
in CIDR form, IPv4 or IPv6.

Since 1.15.2 the same check also refuses these addresses, because a forged
source address could otherwise turn enforcement against them:

- every protected host in the target list
- every address configured on the gateway itself
- loopback, unspecified, multicast and link local addresses

A refused address is logged as a warning and produces no kernel call and no
incident record.

If the whitelist file cannot be parsed, the last good list stays in force and
an error is logged, so a damaged file never reads as an empty whitelist.

## NAT and Shared Addresses

`ddos_blocklist` is an unconditional drop matched on source address. When that
source is a carrier NAT, a corporate egress point, or a proxy, one entry cuts
off every legitimate user sharing it.

Addresses marked as shared are never added to the blocklist. The block call
detects the mark and delegates to the throttle path instead, so the source is
capped rather than dropped.

**What this does and does not fix.** The `hashlimit` rule uses one bucket per
source address, so everyone behind a shared address shares one throttle. This
is harm reduction, not a solution: legitimate users behind that address still
see degraded service, they are just not disconnected.

The underlying problem is that source attribution is destroyed at the gateway,
and only the NAT operator can resolve it. Asking the network that owns the
address to identify the offending host locally is planned work. Improving
detection so a large NAT crowd stops resembling a single source flood needs per
flow features the pipeline does not yet extract.

## Audit Records

Every action is recorded with the source, the protected host, that source's own
rate, and the window's classification.

![The dashboard's Event Log, filterable by classification, one row per record written during the window](images/dashboard-event-log.png)

The same audit trail is exportable, as the raw ledger for a SIEM or as a
generated PDF incident report:

![The dashboard's Incident Response and Reporting page: raw CSV export alongside a compiled PDF report over a chosen time window](images/dashboard-incident-response.png)

![Page one of a generated incident report: event volume, peak rate, and source concentration per window, each against this network's own measured baseline](images/incident-report-example.png)

The rate stored is the individual source's rate, not the window total. Using
the window aggregate meant a fallback throttling fifty sources wrote fifty
identical rows, each claiming the entire attack volume.

Entropy is stored as a window level value on purpose, since it describes the
distribution the decision was made against rather than anything per source.

It comes from the window that drove the action. It was previously read from
the most recent window across all protected hosts, which stamped an action for
one host with another host's measurement.

An unknown entropy is stored as null for the same reason an unknown rate is.
Zero is not a neutral placeholder here: it reads as maximally concentrated
traffic, which is the signature of a single source flood, so an unrecorded
value would assert the opposite of a distributed one.

The rows that record a window verdict rather than an enforcement action,
`Normal`, `Flash Crowd`, and `Anomalous`, name the window's dominant source,
so that source's rate is what they carry. `Anomalous` replaces `Normal` or
`Flash Crowd` as the logged classification for the same row when the
Isolation Forest flags it, rather than adding a separate row.

An unknown rate is stored as null rather than zero. An operator blocking an
address by hand has no measured rate, and zero would read as an observation
that the source sent nothing.

The two rate limit labels record why the cap was applied, which the cap itself
does not distinguish. `Rate Limited` is a source capped under a DDoS verdict.
`Rate Limited (Flash Crowd)` is the dominant source of a window judged a
legitimate flash crowd, capped as a precaution. Both land in the same set, so
without the distinction a precaution is indistinguishable from enforcement
afterwards, and the log filter counted one as the other.

### Naming an Attacker

Only a block names an address as an attacker, and the dashboard's attack
source panel lists nothing else. Blocking requires a DDoS verdict sustained
across `block_hysteresis_windows` and a source the window attributes the
traffic to. Rate limiting requires neither: the aggregate fallback caps every
active flow to the protected host when no individual source is attributable,
so its members are whoever was talking to that host at the time. Presenting
them as confirmed attackers would name bystanders.

The record is held in memory, capped, and restored from the incident log at
startup, because set entries outlive the service. It is intersected with
current set membership on read, so a released address stops being reported.

Every window writes a row per protected host, so most of the table is ordinary
traffic and a scan for enforcement actions would walk past all of it. The
classification is indexed for that reason.
