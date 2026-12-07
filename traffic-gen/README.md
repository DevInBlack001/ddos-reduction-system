# Traffic generators

Two groups of scripts, both run from the attacker or crowd VM against the
victim's targets.

`attacker/` is a copy of the scripts already deployed on the lab's attacker
VM (`192.168.15.104`) and `/usr/local/bin` on the crowd VM, pulled in so this
branch carries what the lab already runs, not just what is new. See each
script's own header for what it does; `attack_overlap` and
`attack_mp_jittered` already document real findings about the sensor's EWMA
decay and about Flash Crowd/DDoS overlap.

`scenarios/` is new for this branch: traffic where the rate alone cannot
decide the label, so the model has to use another feature. Each script reads
a targets file (`host:port` per line) and a source IPs file (one per line,
the same format `scripts/calibrate.py` and the existing attacker scripts
use), and takes its duration and rate as positional arguments with sane
defaults. None of them have been run against the lab yet.

| Script | Label | What it varies while holding rate flat or near-baseline |
|-|-|-|
| `low_and_slow` | DDoS | Rate stays at or below the Normal baseline; many spoofed sources and randomized TTL carry the signal |
| `pulse_flood` | DDoS | Short floods separated by quiet gaps, so the session average rate looks ordinary |
| `proto_shift` | DDoS | Aggregate rate held constant while the protocol mix moves between TCP SYN and UDP |
| `poison_ramp` | DDoS | Rate climbs in small steps over a long session, to test the baseline freeze and its escape |
| `nat_crowd` | Flash Crowd | Real HTTP clients behind a handful of addresses, so entropy and dominance read like a concentrated flood even though the traffic is legitimate |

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
