#!/usr/bin/env python3
"""Writes the Lab Control reference from labctl/manifest.yaml and the script headers.

Usage: make_labctl_reference.py [--detail PATH] [--summary PATH]
  --detail   the full reference: pages, buttons, machine commands and, for every
             entry, its command line, parameters and how the script works
  --summary  one table row per entry for docs/

Needs PyYAML (pip install -r labctl/requirements.txt).
"""
import argparse
import ast
import re
import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
MANIFEST = REPO / "labctl" / "manifest.yaml"
MAX_HEADER_LINES = 80
GROUP_TITLES = {
    "capture": "Capture",
    "validate": "Validate",
    "benchmark": "Benchmark",
    "train": "Train",
    "install": "Install",
}
GROUP_BLURBS = {
    "capture": "Campaigns that record labelled training data from the lab machines.",
    "validate": "Live checks that each end in PASS or FAIL lines.",
    "benchmark": "Benchmark runs and the analysis that reads their results.",
    "train": "Model training, publishing and the analysis around the training set.",
    "install": "Install, update, build and uninstall the system on the gateway or this machine.",
}

MACHINE_ACTIONS = """\
## The Machines page

Each machine shows its state and these buttons. A button is offered only when the
machine's backend supports it.

| Button | libvirt (`virsh`) | VirtualBox (`VBoxManage`) | VMware (`vmrun`) | QEMU |
|-|-|-|-|-|
| Start | `start NAME` | `startvm NAME --type headless` | `start NAME nogui` | starts the launch command from `lab.conf` and records a pidfile |
| Stop | `shutdown NAME` | `controlvm NAME acpipowerbutton` | `stop NAME soft` | QMP `system_powerdown` |
| Force stop | `destroy NAME` | `controlvm NAME poweroff` | `stop NAME hard` | QMP `quit`, then SIGKILL after a short wait |
| Snapshot | `snapshot-create-as NAME SNAP` | `snapshot NAME take SNAP` | `snapshot NAME SNAP` | `savevm SNAP` |
| Restore | `snapshot-revert NAME SNAP` | `snapshot NAME restore SNAP` | `revertToSnapshot NAME SNAP` | `loadvm SNAP` |
| Snapshot list | `snapshot-list NAME --name` | `snapshot NAME list --machinereadable` | `listSnapshots NAME` | `info snapshots` |
| Address | `domifaddr NAME` | guest property lookup | `getGuestIPAddress NAME` | not offered |

Snapshot names use letters, digits, dots, dashes and underscores. A machine whose tool is
missing shows as Not installed, and a tool that cannot be used shows as No access.
"""

PAGES_TEXT = """\
## The pages and their buttons

| Page | Buttons and what they do |
|-|-|
| Overview | No buttons that change anything. It shows machines online, tools ready, the job running now and the last run |
| Machines | Start, Stop, Force stop, Snapshot and Restore for each machine, plus a snapshot list (commands below) |
| Playbooks | One card for every visible entry in the catalogue below. Run opens a short form with the entry's parameters and starts the script. Search and the group filters (Capture, Validate, Benchmark, Train, Install) narrow the cards. Stop ends the running job |
| Results | Lists past runs from `runs/<time>-<id>/` (each holds `log.txt`, `params.json` and `result.json`), shows their tables and charts, and compares two runs |
| Settings | Tool check, a connection test for each machine, and an editor for `lab/lab.conf` |

Only one job runs at a time. A script that needs root only works when Lab Control itself
runs as root. Entries marked dangerous change the state of the lab (they start and stop
services, flush enforcement or generate attack traffic), so the Run form asks for
confirmation first.
"""


def read_header(path: Path) -> str:
    if not path.is_file():
        return ""
    text = path.read_text(errors="replace")
    if path.suffix == ".py":
        try:
            doc = ast.get_docstring(ast.parse(text))
        except SyntaxError:
            doc = None
        return (doc or "").strip()
    out = []
    started = False
    for line in text.splitlines()[:MAX_HEADER_LINES * 3]:
        if line.startswith("#!"):
            continue
        if line.startswith("#"):
            body = line[1:]
            if body.startswith(" "):
                body = body[1:]
            if re.fullmatch(r"[=\-\s]*", body) or body.startswith("shellcheck"):
                started = started or bool(out)
                continue
            out.append(body.rstrip())
            started = True
            if len(out) >= MAX_HEADER_LINES:
                break
        elif line.strip() == "":
            if started and out:
                out.append("")
            continue
        else:
            break
    while out and out[-1] == "":
        out.pop()
    return "\n".join(out).strip()


def command_line(entry: dict) -> str:
    cmd = entry.get("command", "")
    runner = "python3" if cmd.endswith(".py") else "bash"
    params = entry.get("params") or []
    pos = sorted((p for p in params if p.get("position") is not None), key=lambda p: p["position"])
    parts = [runner, cmd]
    parts += [f"<{p['name']}>" for p in pos]
    for p in params:
        if p.get("position") is None and p.get("flag"):
            parts.append(p["flag"] if p.get("type") == "bool" else f"{p['flag']} <{p['name']}>")
    return " ".join(parts)


def param_rows(entry: dict) -> list[str]:
    rows = []
    for p in entry.get("params") or []:
        how = f"position {p['position']}" if p.get("position") is not None else f"`{p.get('flag', '')}`"
        default = p.get("default")
        default = "required" if p.get("required") and default in (None, "") else (f"`{default}`" if default not in (None, "") else "none")
        extra = f"Choices: {', '.join(p['choices'])}." if p.get("choices") else ""
        meaning = " ".join(x for x in (p.get("help", ""), extra) if x)
        rows.append(f"| `{p['name']}` | {p.get('type', 'str')} | {how} | {default} | {meaning} |")
    return rows


def load() -> list[dict]:
    data = yaml.safe_load(MANIFEST.read_text())
    return data.get("entries", [])


def detail(entries: list[dict]) -> str:
    out = ["# Lab Control reference", ""]
    out += [
        "Every button, every command and every script behind them. This page is written by",
        "`scripts/make_labctl_reference.py` from `labctl/manifest.yaml` and the header comment of",
        "each script, so it matches the code. The short version for the repository is",
        "`docs/labctl-reference.md`. Results described here come from the simulated lab",
        "environment.",
        "",
        "Contents: the pages and buttons, the machine commands, then the script catalogue by",
        "group. Each entry gives the card title, the script, the command line Lab Control builds,",
        "the parameters, which machines it needs, and what the script does and how it works.",
        "",
        PAGES_TEXT,
        MACHINE_ACTIONS,
    ]
    visible = [e for e in entries if not e.get("hidden")]
    hidden = [e for e in entries if e.get("hidden")]
    for g in GROUP_TITLES:
        group = [e for e in visible if e.get("group") == g]
        if not group:
            continue
        out += [f"## {GROUP_TITLES[g]} ({len(group)})", "", GROUP_BLURBS[g], ""]
        for e in group:
            out += entry_block(e)
    if hidden:
        out += ["## Helper scripts (no card)", "",
                "These scripts have no card. The scripts above source or call them.", ""]
        for e in hidden:
            out += entry_block(e, helper=True)
    return "\n".join(out).rstrip() + "\n"


def entry_block(e: dict, helper: bool = False) -> list[str]:
    out = [f"### {e['title']}", ""]
    out.append(f"- Card id: `{e['id']}`")
    out.append(f"- Script: `{e.get('command', '')}`")
    if not helper:
        out.append(f"- Command line: `{command_line(e)}`")
        needs = ", ".join(e.get("needs") or []) or "none"
        out.append(f"- Machines needed: {needs}")
        out.append(f"- Changes lab state: {'yes, the Run form asks for confirmation' if e.get('dangerous') else 'no'}")
    if e.get("description"):
        out += ["", e["description"]]
    rows = param_rows(e)
    if rows:
        out += ["", "| Parameter | Type | How it is passed | Default | Meaning |", "|-|-|-|-|-|"] + rows
    header = read_header(REPO / e.get("command", ""))
    if header:
        out += ["", "How it works (the script's own header):", "", "```text", header, "```"]
    out.append("")
    return out


def summary(entries: list[dict]) -> str:
    out = ["# Lab Control reference", "",
           "One row for every card in Lab Control. The wiki page *Lab Control reference* adds the",
           "command line, the parameters and how each script works. This file is written by",
           "`scripts/make_labctl_reference.py`.", ""]
    visible = [e for e in entries if not e.get("hidden")]
    for g in GROUP_TITLES:
        group = [e for e in visible if e.get("group") == g]
        if not group:
            continue
        out += [f"## {GROUP_TITLES[g]}", "", "| Card | Script | What it does |", "|-|-|-|"]
        for e in group:
            desc = (e.get("description") or "").replace("|", "/")
            out.append(f"| {e['title']} | `{e.get('command', '')}` | {desc} |")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--detail")
    ap.add_argument("--summary")
    args = ap.parse_args()
    entries = load()
    if not args.detail and not args.summary:
        ap.error("give --detail and or --summary")
    if args.detail:
        Path(args.detail).write_text(detail(entries))
        print(f"wrote {args.detail}")
    if args.summary:
        Path(args.summary).write_text(summary(entries))
        print(f"wrote {args.summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
