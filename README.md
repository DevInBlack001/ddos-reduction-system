# FLOD System

**First Line Of Defense**

An adaptive two stage Layer 4 volumetric DDoS mitigation gateway.

**Author:** Abdullah Armiyao

**Project:** Adaptive Two Stage Framework for Near Real Time Layer 4 Volumetric
DDoS Mitigation Using Behavioral Traffic Analysis

![The FLOD dashboard overview, five protected targets covering all four classification states at once: Normal, Flash Crowd, DDoS, and Anomalous](docs/images/dashboard-overview.png)


## What It Does

Most DDoS mitigation uses fixed thresholds: block anything sending more than
some hard coded number of packets per second. That fails in both directions.
Legitimate traffic spikes during a busy period and the people using the
service get blocked, or an attacker stays just under the line and gets
through.

FLOD learns what your normal traffic looks like and moves its own detection
boundaries to match. It distinguishes a DDoS flood from a flash crowd, a
legitimate surge, without anyone adjusting a threshold by hand.

It sits inline on a gateway between the traffic source and the hosts being
protected, and drops or throttles offending sources in the kernel.

The dashboard names the addresses it blocked as attackers, so someone who does
not already know the network layout can tell which senders were hostile.
Throttled addresses are listed separately, because throttling is also used as a
precaution and is applied to whole groups at once.


## How It Is Built

**Stage 1** is a Rust sensor on the packet path. It captures every packet
headed for a protected host, computes rate and source diversity over short
windows, and compares them against a baseline it maintains itself. It does only
arithmetic, so it stays out of the way of traffic.

**Stage 2** is a Python service. It receives a summary from Stage 1 once per
window, classifies it with a Random Forest, and issues kernel level enforcement
through the host's firewall (nftables, iptables, ipset, firewalld or ufw, with an
optional XDP block path). An Isolation Forest runs alongside it on every
window, flagging traffic unlike anything either model has learned, surfaced as
a separate `Anomalous` state that does not drive enforcement. Stage 2 also
serves the web dashboard.

The two are connected by a Unix domain socket.

A gateway with several ingress interfaces, for example two network cards on two networks, can
capture all of them at once. Their traffic is merged into one window per
protected host, so detection sees the whole gateway, and each interface also
keeps its own reading, shown beside the merged one on the dashboard.

Stage 2 also samples the health of the two services and the receive loss
every 10 seconds by default (`FLOD_SYSTEM_SAMPLE_INTERVAL_SECS`), and stores each
interface's reading with it. The PDF incident report draws on those samples for its
System performance and Receive loss sections, and lists each capture interface
under Capture interfaces with its average and peak over the report window.


## Learning From Its Own Traffic

The models are trained on captured, labeled traffic, and a deployment keeps
capturing more. Windows the Isolation Forest finds unfamiliar, and windows
the Random Forest confidently calls DDoS, are written to capture files. A
periodic job re-scores them with the Random Forest and a second, differently
built model, and stages a row for training only when both pick the same class
with high confidence and both were trained after the row was captured. A
review page in the dashboard shows the staged rows, 500 to a page, and a
person decides whether to merge them into the training data or discard them.
Nothing reaches the training set on its own.


## Scope

FLOD works on Layer 4 volumetric floods visible from packet headers alone:
rate, source IP entropy, protocol mix, and how concentrated traffic is on its
busiest source. In practice that means floods which are both high volume and
concentrated, arriving from a bounded set of real addresses.

One thing is explicitly out of scope, and one is partially addressed:

**Application layer attacks.** No request content is parsed, so low and slow
request floods and connection exhaustion are outside what a header only feature
set can observe.

**Randomized source spoofing.** Forging a new source address per packet raises
entropy, which inverts the signal the address based
features look for. Source port entropy, TTL variance, and TCP SYN
fingerprint diversity are invariant under address forgery and close this
detection blind spot, but detecting a spoofed flood is a narrower problem
than stopping one: blocking a forged address still blocks whoever really
owns it while the attacker goes free, so safe enforcement against this
class remains open. See
[Detection](docs/detection.md) and the [Explainer](docs/explainer.md).


## Quick Start

```bash
git clone https://github.com/DevInBlack001/ddos-reduction-system.git
cd ddos-reduction-system
sudo bash scripts/install.sh --interface <IFACE> --victim-ips <IP1>,<IP2>

sudo systemctl enable --now ddos-stage2
sudo systemctl enable --now ddos-stage1
```

For several ingress interfaces, give a comma list: `--interface <IFACE1>,<IFACE2>`.
The egress option takes the same form: `--egress-interface <IFACE1>,<IFACE2>`.

The installer builds Stage 1, then copies Stage 2's code and virtual
environment into `/opt/flod/stage2` (root owned) and sets up the
administrative account there, since Stage 2 runs as root and must not
execute anything from the checkout an unprivileged account can still
write to. Mutable state, the database, JSON config, trained models, lives
in `/var/lib/flod`. The checkout itself is only ever a source from here
on; re-running `scripts/install.sh` or `scripts/update.sh` refreshes the
installed copy from it. See [Security](docs/security.md) for why.

The installer also downloads the published portable starting models from the
latest [`models-*` release](https://github.com/DevInBlack001/ddos-reduction-system/releases/tag/models-2.7.0)
into `/var/lib/flod` (signed and checksummed, and only when none exist). They
were trained in the simulated lab environment, so they are a starting point: the
retrain timer replaces them with models trained on your own traffic.
`scripts/fetch_models.sh` runs the download on its own.

The data they were trained on is published too. The current training set is in the
[`lab-datasets-20261230` release](https://github.com/DevInBlack001/ddos-reduction-system/releases/tag/lab-datasets-20261230),
the v11 set is
[`lab/training_data_merged_v11_20261228.csv`](lab/training_data_merged_v11_20261228.csv)
in this repository, and the other lab datasets and packet captures are in the
[`lab-datasets-20261228` release](https://github.com/DevInBlack001/ddos-reduction-system/releases/tag/lab-datasets-20261228)
and the earlier `lab-datasets-*` releases.
Both releases link to each other, and [Training](docs/training.md) describes the
columns and labels.

The dashboard is on port 8000, over HTTPS once the installer's self signed
certificate is in place. Full instructions, including the network layout
this depends on, are in the [wiki](https://github.com/DevInBlack001/ddos-reduction-system/wiki).

The installer also sets up the eBPF build toolchain when it can, matching
whatever LLVM your distribution ships. That part is optional: without it the
sensor still builds and runs on libpcap.

The sensor has two capture backends. libpcap is the default and works
anywhere. With the toolchain in place, `--capture-mode kernel` counts packets
in the driver path via XDP and TC instead, waking user space once per window. Detection is identical either way.

Detection tuning is measured. `scripts/calibrate.py` reads
the sensor's own log, samples ordinary traffic, and works out where the anomaly
boundaries belong on your network.

To try it without installing anything, run it out of the working copy:

```bash
sudo bash scripts/run.sh
```

It asks for each value it needs, offers a default for every one, and asks
whether to start Stage 2 as well. Add `--defaults` to accept everything without
being asked.

To run the test suites:

```bash
scripts/test.sh
```


## Lab Control

`scripts/labctl.sh` starts a local web console on `127.0.0.1:8765` that runs the lab
scripts, drives the lab VMs (libvirt, VirtualBox, VMware, QEMU) and shows the
results. See [docs/labctl.md](docs/labctl.md).

## Documentation

**[Wiki](https://github.com/DevInBlack001/ddos-reduction-system/wiki)**, for running the system:

| Page | Covers |
|-|-|
| Installation | Requirements, network placement, first login |
| Configuration | Sensor flags, enforcement tuning, alerts |
| Dashboard Guide | Every page in the console |
| Troubleshooting | When something is not working |

**docs/**, for understanding or changing it:

| Document | Covers |
|-|-|
| [Architecture](docs/architecture.md) | The pipeline, threading, capture tuning, egress measurement, capture on several interfaces |
| [Detection](docs/detection.md) | Welford, EWMA, entropy, anomaly boundaries, baseline persistence |
| [Explainer](docs/explainer.md) | Every term and every wire format field, explained for a non-technical reader |
| [IPC](docs/ipc.md) | The feature vector wire format and the per interface report |
| [Enforcement](docs/enforcement.md) | Classification, the four mitigation tiers, NAT handling, firewall backends |
| [Playbooks](docs/playbooks.md) | Operator-defined trigger/stage sequences layered on top of the four tiers |
| [Alerts](docs/alerts.md) | Discord, email, Telegram, and a generic webhook for anything else |
| [Training](docs/training.md) | Capturing labelled data and training the model |
| [Testing](docs/testing.md) | Running both test suites |
| [Security](docs/security.md) | The hardening pass and the threat model |
| [Roadmap](docs/roadmap.md) | Completed and planned versions |
| [Beyond Layer 4](docs/roadmap-beyond-l4.md) | The direction past Layer 4, as part of a bigger system |
| [Benchmark Results](docs/benchmark-results.md) | FLOD vs. a fixed threshold: hardware, methodology, full output |
| [Live Benchmark](docs/benchmark-live-v1.3.0.md) | The seven phase traffic campaign against the deployed gateway |
| [Backend Benchmark](docs/benchmark-backends.md) | Kernel and libpcap compared on throughput, bandwidth, packet latency, CPU, switching, and the gateway's limits |
| [Lab Control](docs/labctl.md) | The local web console that runs the lab scripts and drives the lab VMs |
| [Scripts](scripts/README.md) | What each script in `scripts/` does: install, build, models, training data, benchmarks, validation |
| [Lab automation](lab/README.md) | The capture campaigns, lab network and datasets |
| [Traffic generators](traffic-gen/README.md) | The attacker, crowd and scenario generators and which script runs each |
| [Presentation](docs/presentation.md) | A terminal walkthrough of the pipeline, stage by stage |
| [Lessons Learned](docs/lessons-learned.md) | Real bugs found during development, kept for what they generalize to |

[CONTRIBUTING.md](CONTRIBUTING.md) covers development setup and conventions.
[SECURITY.md](SECURITY.md) covers reporting vulnerabilities.


## Authorship

This project is my own. The concept, the architecture, the two stage design,
the detection approach, the enforcement policy, the feature set, and every
functional decision across all versions originated with me. I built it as a
learning exercise in network security, statistical detection, and systems
programming, and I directed its design and evolution throughout.

I used AI as a coding assistant during implementation, writing and refactoring
code to my specifications and acting as a sounding board while I worked through
design trade offs. The decisions about what to build, why, and how the system
should behave were mine.


## Status

A personal, open source project, and a working system, but not one that has
been through the adversarial testing that a security product in regular use needs.
Deploy it on a lab network or somewhere you can afford to have it be wrong.

The current release is 2.9.0 (29 Dec 2026). Milestones V1 to V15 are done: the
libpcap and kernel (XDP and eBPF) capture backends, adaptive baselines,
a RandomForest and an Isolation Forest, automatic labeling, firewall backends
(nftables, iptables, ipset, firewalld, ufw and an XDP block path), and capture on
several interfaces with a baseline per interface. Every figure in the
documentation comes from a simulated lab environment, and the live validation and
benchmark scripts are in `scripts/`. The kernel and libpcap backends were
compared in that environment; see [benchmark-backends](docs/benchmark-backends.md).

Known limits are in [known gaps](docs/known-gaps.md). Release numbers before
2.8.1 were corrected after the fact; see
[lessons learned](docs/lessons-learned.md#renumbering-by-intent-29-dec-2026).


## Licence

See [LICENSE](LICENSE).
