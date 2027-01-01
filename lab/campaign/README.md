# campaign

Session definitions and shared helpers for the capture campaigns. Nothing in
this folder runs on its own. The runners one level up (`run_campaign.sh`,
`run_mixed_campaign.sh`, `run_spoof_campaign.sh`, `run_ttl_campaign.sh`)
source `lab.conf`, then the helpers and the session files they need, then call
the `run_*_sessions` function each file defines.

## ETL in this folder

This folder is the extract step of a capture to training set pipeline:

- **Extract.** Each session function restarts the sensor on the gateway, runs
  a generator on the attacker or crowd host, sets the label, and copies the
  sensor's CSV back. `common.sh` and the session files do this.
- **Transform.** Rows are cleaned and relabelled after capture. The Clean
  Rule and the forged-source rate rule are in `docs/training.md`. The scripts
  here do not do this step.
- **Load.** Cleaned captures are merged into a versioned training set. Stage 2
  merges staged rows into `TRAINING_CSV_PATH`, and the version lineage is in
  `lab/README.md`.

## Files

| File | Role |
|-|-|
| `common.sh` | Shared helpers: SSH wrappers (`gw`, `attacker`, `crowd`, `victim`), `push_scripts`, `setup_fixtures` and `teardown_fixtures`, `start_stage1` and `stop_stage1`, `set_label`, `wait_warmup`, and the randomisation helpers `rand_range`, `jitter` and `rate_arg`. Sourced by every runner. |
| `progress.sh` | Pause and resume state, with no dependency on `lab.conf` or SSH: `campaign_session_done`, `campaign_session_finished`, `campaign_request_pause`, `campaign_pause_requested`, `campaign_clear_pause`, `campaign_reset_progress`, `campaign_progress_summary`. State is in `CAMPAIGN_STATE_DIR` (default `lab/.campaign`). `common.sh` sources it and adds `campaign_gate`, which every session function calls first: it skips a session already done when `CAMPAIGN_RESUME=1`, and pauses the campaign at the boundary when a pause was requested. Each session records itself done when it ends. |
| `normal.sh` | `session_normal` and `run_normal_sessions`: 18 `normal_mix` sessions, label 0 |
| `flash_crowd.sh` | `session_flash_crowd` and `run_flash_crowd_sessions`: 18 sessions, label 1, using `nat_crowd`, `nat_crowd_dense` and `wide_crowd_surge` |
| `ddos.sh` | `session_ddos` and `run_ddos_sessions`: 18 sessions, label 2, covering the attack scenarios in `traffic-gen/` |
| `mixed.sh` | `session_mixed` and `run_mixed_sessions`: 8 sessions of Normal with a Flash Crowd added, labels 0 then 1 |
| `spoof.sh` | `push_spoof_scripts`, `session_spoof` and `run_spoof_sessions`: 18 forged-source sessions in `fixed`, `varied` and `mixed` modes, label 2 |
| `ttl.sh` | `push_ttl_scripts`, `session_ttl_normal`, `session_ttl_crowd` and `run_ttl_sessions`: 6 Normal and 6 Flash Crowd sessions with per-source TTL |
| `http_response.sh` | Responder for the victim's HTTP listener. It reads the request headers until a blank line, then answers `HTTP/1.1 200 OK` with the body `ok` and closes. `setup_fixtures` runs it per connection with `nc -lk -e`. |
| `attack_rand_spoof` | Bash script. Floods the target with `hping3 --rand-source`, so every packet has a forged source. Modes: `fixed` (one TTL and window), `varied` (each worker its own), `mixed` (varied hping3 plus `attack_raw_spoof`). Usage: `attack_rand_spoof [targets_file] [duration] [fixed|varied|mixed] [workers_per_target]`. |
| `attack_raw_spoof` | Python 3 script with a `python3` shebang, no extension. A raw-socket SYN flood with a fresh forged source per packet. Each worker takes one stack profile (TTL, TCP window, TCP option order). Needs root. Usage: `attack_raw_spoof targets_file duration [workers_per_target]`. |
| `__pycache__/` | Python bytecode cache for `attack_raw_spoof`. The runners copy the script, not this cache. Git-ignored. |

The generators that the session files push are not in this folder. They come
from `traffic-gen/attacker/` and `traffic-gen/scenarios/`, and `push_scripts`,
`push_spoof_scripts` and `push_ttl_scripts` copy them to the hosts. The
spoof generators are the exception: they are in this folder, and
`push_spoof_scripts` copies them from here.

## Session timing

Every session restarts the sensor with the label at 0, starts the generator,
and waits out warm-up (`WARMUP_S`, default 260 seconds, then until every target has
finished warming up, at most `WARMUP_MAX_S`, default 700) before the label is set. The `normal.sh` and `ttl.sh` runners pause 15 seconds
between sessions. Session length is set by each generator's duration argument
and by the `sleep` calls in each session function.

## Environment

These variables change behaviour without editing a file:

- `WARMUP_S`: least warm-up wait in seconds
- `WARMUP_MAX_S`: most the warm-up wait may last (default 700)
- `WARMUP_IDLE_S`: least wait when no warm-up window was logged, as in an idle lab (default 430)
- `STRUCTURE_FOCUS`: 1 (default) keeps the rate argument in a narrow band
  around one value per scenario. 0 uses the full sweep.
- `SPOOF_MODES`: space-separated subset of `fixed varied mixed`
