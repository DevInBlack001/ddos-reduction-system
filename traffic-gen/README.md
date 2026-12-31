# Traffic generators

Two groups of scripts, both run from the attacker or crowd VM against the
victim's targets.

`attacker/` is a copy of the scripts deployed on the lab's attacker VM
(`192.168.15.104`) and in `/usr/local/bin` on the crowd VM. See each script's
own header for what it does; `attack_overlap` and `attack_mp_jittered` document
findings about the sensor's EWMA decay and about Flash Crowd and DDoS overlap.

`scenarios/` holds traffic where the rate alone cannot decide the label, so the
model has to use another feature. Each script reads a targets file (`host:port`
per line) and a source IPs file (one per line, the same format
`scripts/calibrate.py` and the attacker scripts use), and takes its duration
and rate as positional arguments with defaults. The scripts are deployed to the
lab VMs by `lab/campaign/common.sh` and run by the capture campaigns in
`lab/campaign/` and `lab/resume_campaign_run2*.sh`; the table names the script
that runs each one. `docs/training.md` records the sessions and what each
scenario showed.

| Script | Label | What it varies | Run by |
|-|-|-|-|
| `low_and_slow` | DDoS | Rate stays at or below the Normal baseline; many spoofed sources and randomized TTL carry the signal | `lab/campaign/ddos.sh` |
| `pulse_flood` | DDoS | Short floods separated by quiet gaps, so the session average rate looks ordinary | `lab/campaign/ddos.sh` |
| `proto_shift` | DDoS | Aggregate rate held constant while the protocol mix moves between TCP SYN and UDP | `lab/campaign/ddos.sh` |
| `port_fixed_flood` | DDoS | Spoofed sources and TTL like `low_and_slow`, but one fixed source port and TCP window, so only port entropy and fingerprint diversity give it away | `lab/campaign/ddos.sh` |
| `fingerprint_chaos` | DDoS | Few sources at moderate rate, so it reads like a Flash Crowd, with every packet randomizing TCP window, source port and timestamp option | `lab/campaign/ddos.sh` |
| `concentrated_flood` | DDoS | A handful of fixed, unspoofed sources at flood rate, the shape where entropy itself is the signal | `lab/campaign/ddos.sh` |
| `concentrated_low_rate` | DDoS | The same concentrated sources paced to a low rate, so rate alone cannot answer | `lab/campaign/ddos.sh`, `lab/campaign/flash_crowd.sh` |
| `slowloris` | DDoS | A Layer 7 slow headers attack with real handshaken connections from the host's own address | `lab/campaign/ddos.sh` |
| `flow_hold` | DDoS | Many real sources each hold a handshaked connection open with one small header every 10 to 15 seconds, so rate and entropy stay ordinary and only flow state shows it | `lab/campaign/flow_state.sh` |
| `udp_pseudo_flows` | DDoS | Low rate UDP where every datagram is a new flow from a new source port | `lab/campaign/flow_state.sh` |
| `syn_trickle` | DDoS | A slow trickle of SYNs from many real sources that never complete a handshake | `lab/campaign/flow_state.sh` |
| `proto_traffic` | Normal, Flash Crowd or DDoS | One generator for ICMP echo, UDP, SCTP, GRE and ESP in three shapes: `normal` (a few sources, low rate), `crowd` (many sources, rate climbing to a surge) and `attack` (high steady rate, per packet TTL) | `lab/campaign/protocols.sh` |
| `keepalive_clients` | Normal | Legitimate clients holding persistent connections with a request every 5 to 20 seconds, the benign counterpart of `flow_hold` | `lab/campaign/flow_state.sh` |
| `poison_ramp` | DDoS | Rate climbs in small steps over a long session, to test the baseline freeze and its escape | `scripts/validate_v11_drift.sh` |
| `nat_crowd` | Flash Crowd | Real HTTP clients behind a handful of addresses, so entropy and dominance read like a concentrated flood even though the traffic is legitimate | `lab/campaign/flash_crowd.sh` |
| `nat_crowd_dense` | Flash Crowd | Two NAT addresses and enough clients to push rate and dominance into the range of a concentrated flood | `lab/campaign/flash_crowd.sh` |
| `wide_crowd_surge` | Flash Crowd | Rate pushed to DDoS territory while spreading across the whole address pool, so entropy stays in Flash Crowd's range | `lab/campaign/flash_crowd.sh` |
| `ttl_crowd` | Flash Crowd | A crowd where every source address has its own TTL, so TTL variance is not zero | `lab/campaign/ttl.sh` |
| `normal_mix` | Normal | Real HTTP clients in four ordinary profiles, so Normal is not learned from one narrow pattern | `lab/campaign/normal.sh` |
| `ttl_normal` | Normal | Browsing traffic where every source address has its own TTL | `lab/campaign/ttl.sh` |

The crowd VM has a second link, on the `lab3` network, that reaches the gateway's
`enp8s0` interface. Its source addresses are listed in `lab/vm/source_lab3.txt`
(192.168.16.4 to .99, added by `scripts/prepare_benchmark_lab.sh`). Pass that
file as the source IPs file, or set `SOURCE_IPS_FILE` for Locust, and the traffic
enters the gateway on `enp8s0`. Sources from `source.txt` enter on `enp2s0`.

Each of these should also be run at more than one baseline traffic level
(the `--rate-sigma-floor`/calibration the target was tuned against), since
that is what the portable feature set in `stage2/portable_features.py` is
meant to hold up under. Pair every DDoS scenario here with a volume-matched
Flash Crowd or Normal session with the same rate, since a scenario with no
same-volume counterpart cannot show whether rate is still doing the work.

Before running any of these against a target, calibrate a real baseline
first (`scripts/calibrate.py`), the same way every other capture in this
project does; a script run here against a cold, uncalibrated target produces
a session with no real baseline to compare against.
