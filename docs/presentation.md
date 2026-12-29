# Presentation

`scripts/present.py` walks through the FLOD pipeline in the terminal, one stage at
a time. Each section shows a title, a short description, and the numbered steps of
that stage. The content lives in `docs/presentation/stages.json`.

```bash
python3 scripts/present.py                   # step through with Enter
python3 scripts/present.py --auto 4          # advance every 4 seconds
python3 scripts/present.py --stage baseline  # start at one stage
python3 scripts/present.py --run             # also run each step's demo command
python3 scripts/present.py --list            # list the stages
python3 scripts/present.py --check           # validate the stages file
```

## Stages

| Id | Stage |
|-|-|
| `capture` | Stage 1: Packet capture |
| `windows` | Stage 1: Windows and features |
| `baseline` | Stage 1: Adaptive baseline |
| `handoff` | The handoff between stages |
| `classification` | Stage 2: Classification |
| `enforcement` | Stage 2: Enforcement |
| `dashboard` | Dashboard, alerts and reports |
| `learning` | The learning loop |
| `benchmark` | Benchmarking the gateway |

## Demo commands

A step can carry a `command`, a list of strings. With `--run` the presenter runs it
without a shell, waits at most 15 seconds, and shows up to 20 lines of output.
The shipped commands only read state (the sensor's log, the socket directory, the
firewall status and the sensor version), and each one runs on the gateway over SSH
with the lab key in `.lab-ssh/`, so the presenter can run on any machine that
reaches the gateway, from the repository root. Nothing is started, stopped or
changed. A program that is not installed or a path that does not exist is reported
on the slide and the presentation continues.

In Lab Control the playbook "Walk through the FLOD pipeline" has no keyboard, so it
steps on a timer (`present.py --auto`): "Seconds on each step" (6 by default,
about 8 minutes for the whole tour) and "Run each step's read only demo command"
(`--run`, ticked), which runs the demo commands on the gateway over SSH. Leave List and
Check unticked for the tour, since List only prints the stage names and Check only
validates the stages file.

## Adding or changing a stage

Edit `docs/presentation/stages.json`. A stage has an `id`, a `title`, a `description`
and a list of `steps`, each a string or an object with `text` and an optional
`command`. Keep one stage per piece of the pipeline, describe what it does and not how
the code is arranged, and update the stage in the same change that alters the
behavior. Run `python3 scripts/present.py --check` before committing.
