"""
firewall_cli.py: inspect and choose the firewalls FLOD enforces through.

    python3 firewall_cli.py detect          what is on this host and why
    python3 firewall_cli.py status          what is in use now (human readable)
    python3 firewall_cli.py select          choose interactively and save
    python3 firewall_cli.py select all      or auto, all, or names like nftables,xdp
    python3 firewall_cli.py flush           empty every block and rate cap
    python3 firewall_cli.py count block     entries enforced (block or ratelimit)
    python3 firewall_cli.py members block   the addresses enforced, one per line

`detect`, `status`, `flush`, `count` and `members` change nothing but the
entries they are asked to empty, and work while Stage 2 is stopped.
"""

import json
import os
import sys

import firewall_env

firewall_env.apply(__file__)

import firewall
from firewall_base import KIND_BLOCK, KIND_RATELIMIT


def _print_detection(detections):
    for d in detections:
        state = "usable" if d.available else "not usable"
        print(f"{d.name:13} {state:11} {d.reason}")


def main(argv):
    command = argv[1] if len(argv) > 1 else "detect"
    manager = firewall.manager

    if command == "detect":
        detections = firewall.detect_all()
        if "--json" in argv:
            print(json.dumps([d.as_dict() for d in detections], indent=2))
        else:
            _print_detection(detections)
            print("auto would use:", ", ".join(firewall.choose_auto(detections)) or "nothing")
        return 0

    if command == "status":
        names = manager.adopt()
        request, source = firewall.load_choice()
        print(f"mode: {request['mode']} ({source})")
        print("in use:", ", ".join(names) or "nothing")
        _print_detection(manager.detections)
        return 0

    if command == "select":
        detections = firewall.detect_all()
        if len(argv) > 2:
            raw = argv[2].lower()
            if raw in ("auto", "all", "ask"):
                mode, picks = raw, []
            else:
                mode, picks = "list", [p.strip() for p in raw.split(",") if p.strip()]
                usable = {d.name for d in detections if d.available}
                bad = [p for p in picks if p not in usable]
                if bad:
                    print(f"Not usable on this host: {', '.join(bad)}", file=sys.stderr)
                    return 2
        else:
            mode, picks = firewall.prompt_operator(detections)
        firewall.save_choice(mode, picks)
        print(f"Saved: {mode} {', '.join(picks)}".rstrip())
        print("Restart Stage 2 (or apply it on the dashboard) for it to take effect.")
        return 0

    if command == "flush":
        manager.adopt()
        ok = manager.flush()
        print("flushed" if ok else "some entries could not be flushed", file=sys.stdout if ok else sys.stderr)
        return 0 if ok else 1

    if command == "count":
        kind = argv[2] if len(argv) > 2 else KIND_BLOCK
        if kind not in (KIND_BLOCK, KIND_RATELIMIT):
            print("count takes block or ratelimit", file=sys.stderr)
            return 2
        manager.adopt()
        print(manager.count(kind))
        return 0

    if command == "members":
        kind = argv[2] if len(argv) > 2 else KIND_BLOCK
        if kind not in (KIND_BLOCK, KIND_RATELIMIT):
            print("members takes block or ratelimit", file=sys.stderr)
            return 2
        manager.adopt()
        for member in manager.members(kind):
            print(member["ip"])
        return 0

    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
