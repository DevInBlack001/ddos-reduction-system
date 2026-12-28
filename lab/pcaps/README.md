# pcaps

Per-phase packet captures from the 19 Dec benchmark, `benchmark_20261219/`.
This folder is the transform step of the lab's capture path: one full
ingress capture (`lab/raw/`) is split by phase, so each traffic class can be
used on its own. It is one step, with no load stage of its own.

## What is in the working copy

| Path | Contents |
|-|-|
| `benchmark_20261219/SHA256SUMS` | 40 SHA-256 lines: 20 files under `kernel/` and 20 under `pcap/`, with folder paths |

The `kernel/` and `pcap/` folders are git-ignored and are not present in this
working copy. Their files are assets of the GitHub release
`lab-datasets-20261219`, which carries its own `SHA256SUMS` with flat names.

## Naming

Each file is `<backend>_<phase number>_<phase>.pcap.gz`. The backend is
`kernel` (the eBPF backend) or `pcap` (the libpcap backend). The phase is one of:

| Phase numbers | Phase |
|-|-|
| 01 | `warmup`: Normal traffic while the sensor learns its baseline |
| 02, 03, 04 | `normal`, `flash_crowd`, `attacker`: one class alone |
| 05, 06, 07 | `normal_flashcrowd`, `normal_attacker`, `flashcrowd_attacker`: two classes |
| 08 | `all_three`: all three classes |
| 10, 11 | `attacker_mixed`, `normal_attacker_mixed` |
| 13, 14 | `attacker_shapeb`, `normal_attacker_shapeb` |
| 16, 17 | `attacker_syn_flood`, `normal_attacker_syn_flood` |
| 19, 20 | `attacker_mp_flood`, `normal_attacker_mp_flood` |
| 22, 23 | `attacker_single_mp`, `normal_attacker_single_mp` |
| 25, 26 | `attacker_overlap`, `normal_attacker_overlap` |

Phase numbers 09, 12, 15, 18, 21 and 24 are absent from the checksum list.
Each backend has the same 20 numbers.

## Splitting a new capture

`scripts/split_benchmark_pcap.py` does this step. It reads the session pcap once
and writes each packet to the phase its timestamp falls in, using the
`phase_boundaries.tsv` that `scripts/benchmark_live.sh` writes for each backend
run. Phases named `gap_*` and the session markers are skipped.

```bash
python3 scripts/split_benchmark_pcap.py capture.pcap lab/pcaps/benchmark_20261219 \
    kernel=<session>/kernel_run1/phase_boundaries.tsv \
    pcap=<session>/pcap_run1/phase_boundaries.tsv
```

Boundary times are UTC, matching the capture's own timestamps.

## Notes

- The capture was taken at the gateway's ingress with a 96-byte snaplen, so
  headers are present and payloads are not (from the source capture in `lab/raw/`).
- Under the kernel backend, the XDP program drops blocked sources before the
  capture point, so the attack files under `kernel/` hold fewer packets than
  the same phases under `pcap/`, which follows from how the two backends differ.
  The packet counts were not re-checked for this README.
