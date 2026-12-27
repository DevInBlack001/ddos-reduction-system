"""
firewall_selftest.py: live checks of the firewall backends, run on the host
that enforces. Used by scripts/validate_firewall_backends.sh.

    python3 firewall_selftest.py backend <name>   one backend end to end
    python3 firewall_selftest.py modes            auto, all, ask and list
    python3 firewall_selftest.py add <names> <block|ratelimit> <ip> [seconds]
    python3 firewall_selftest.py remove <names> <ip>

Each check prints PASS or FAIL. Addresses come from the documentation range
and are removed again. Entries are checked with the firewall's own tool, not
only through FLOD, so a backend that reports success without enforcing fails.
"""

import json
import os
import sys
import tempfile
import time
from unittest import mock

if ("FLOD_STATE_DIR" not in os.environ and os.path.realpath(__file__).startswith("/opt/flod/")
        and os.path.isdir("/var/lib/flod")):
    os.environ["FLOD_STATE_DIR"] = "/var/lib/flod"

import firewall
from firewall_base import KIND_BLOCK, KIND_RATELIMIT, run

TEST_BLOCK = "198.51.100.77"
TEST_RATE = "198.51.100.78"
TEST_VICTIM = "192.0.2.250"

results = {"pass": 0, "fail": 0}


def check(ok, text):
    results["pass" if ok else "fail"] += 1
    print(f"{'PASS' if ok else 'FAIL'}  {text}")
    return ok


def native_has(name, ip, kind=KIND_BLOCK):
    """True when the firewall's own tooling lists the address."""
    sets = {KIND_BLOCK: ("ddos_blocklist", "blocklist"), KIND_RATELIMIT: ("ddos_ratelimit", "ratelimit")}
    ipset_name, nft_name = sets[kind]
    if name in ("ipset", "iptables-nft", "ufw"):
        return run(["ipset", "test", ipset_name, ip]).returncode == 0
    if name == "nftables":
        return run(["nft", "get", "element", "inet", "flod", nft_name, f"{{ {ip} }}"]).returncode == 0
    if name == "firewalld":
        if kind == KIND_RATELIMIT:
            return run(["nft", "get", "element", "inet", "flod", nft_name, f"{{ {ip} }}"]).returncode == 0
        res = run(["firewall-cmd", f"--ipset={ipset_name}", f"--query-entry={ip}"])
        return res.returncode == 0
    if name == "xdp":
        import firewall_xdp
        res = run(["bpftool", "-j", "map", "dump", "pinned", firewall_xdp.pin_path()])
        try:
            wanted = [f"0x{int(p):02x}" for p in ip.split(".")]
            return any(e.get("key") == wanted for e in json.loads(res.stdout or "[]"))
        except ValueError:
            return False
    return False


def disrupt(name, backend):
    """Break the way a reload or restart would. Returns a description."""
    if name == "nftables":
        run(["nft", "delete", "table", "inet", "flod"])
        return "deleted the inet flod table"
    if name in ("ipset", "iptables-nft"):
        backend._ipt("-D", *backend._block_rule("INPUT"))
        return "removed the INPUT hook"
    if name == "ufw":
        backend._ipt("-D", *backend._block_rule("ufw-before-input"))
        run(["ufw", "reload"])
        return "reloaded ufw"
    if name == "firewalld":
        run(["firewall-cmd", "--reload"])
        return "reloaded firewalld"
    if name == "xdp":
        script = "/usr/local/lib/ddos_stage1/pin-block-map.sh"
        run([script])
        return "re-pinned the map (a new pin, as after a sensor restart)"
    return "nothing"


def backend_checks(name):
    cls = firewall.BY_NAME.get(name)
    if cls is None:
        return check(False, f"{name}: unknown backend")
    detection = cls.detect()
    if not check(detection.available, f"{name}: detected as usable ({detection.reason})"):
        return False
    mgr = firewall.FirewallManager()
    active = mgr.use([name])
    if not check(active == [name], f"{name}: set up and active"):
        return False
    backend = mgr.active()[0]
    check(backend.status()["healthy"], f"{name}: hook reported healthy")

    check(mgr.add(KIND_BLOCK, [TEST_BLOCK], 120), f"{name}: block accepted")
    check(native_has(name, TEST_BLOCK), f"{name}: block visible in the firewall's own listing")
    check(any(m["ip"] == TEST_BLOCK for m in mgr.members(KIND_BLOCK)), f"{name}: block listed by FLOD")

    if KIND_RATELIMIT in backend.supports:
        check(mgr.add(KIND_RATELIMIT, [TEST_RATE], 120), f"{name}: rate cap accepted")
        check(native_has(name, TEST_RATE, KIND_RATELIMIT), f"{name}: rate cap visible in the firewall's own listing")
    else:
        check(not mgr.add(KIND_RATELIMIT, [TEST_RATE], 120),
              f"{name}: declines rate caps (blocks only)")

    how = disrupt(name, backend)
    time.sleep(1)
    restored = mgr.reconcile()
    check(name in restored, f"{name}: the monitor noticed the loss and restored enforcement ({how})")
    check(native_has(name, TEST_BLOCK), f"{name}: the block is back after the restore")

    check(mgr.remove(TEST_BLOCK), f"{name}: release accepted")
    check(not native_has(name, TEST_BLOCK), f"{name}: block gone from the firewall's own listing")
    if KIND_RATELIMIT in backend.supports:
        mgr.remove(TEST_RATE)
        check(not native_has(name, TEST_RATE, KIND_RATELIMIT), f"{name}: rate cap gone")

    if "victim" in backend.supports:
        check(mgr.limit_victim(TEST_VICTIM, 500), f"{name}: victim limit installed")
        check(isinstance(mgr.victim_dropped(TEST_VICTIM), int), f"{name}: victim drop count readable")
        mgr.release_victim(TEST_VICTIM, 500)
        check(mgr.victim_dropped(TEST_VICTIM) == 0, f"{name}: victim limit removed")
    return True


def mode_checks():
    detections = firewall.detect_all()
    usable = [d.name for d in detections if d.available]
    check(len(detections) == len(firewall.BACKEND_CLASSES), "modes: detection reports every known backend")
    check(bool(firewall.choose_auto(detections)), "modes: auto picks a backend on this host")

    names, _ = firewall.resolve_names("all", [], detections)
    check(sorted(names) == sorted(usable), "modes: all selects exactly the usable backends")
    unusable = [d.name for d in detections if not d.available]
    if unusable:
        names, note = firewall.resolve_names("list", [usable[0], unusable[0]], detections)
        check(names == [usable[0]] and unusable[0] in note, "modes: a list drops an unusable name and says so")

    path = tempfile.mktemp(suffix=".json")
    env = {k: v for k, v in os.environ.items() if k != "FLOD_FIREWALL"}
    env.update({"FIREWALL_CONFIG_PATH": path, "FLOD_FIREWALL": "ask"})
    with mock.patch.dict(os.environ, env, clear=True):
        import config
        old = config.FIREWALL_CONFIG_PATH
        config.FIREWALL_CONFIG_PATH = path
        try:
            mgr = firewall.FirewallManager()
            with mock.patch.object(mgr, "_activate", side_effect=lambda n: n):
                chosen = mgr.configure(interactive=False, detections=detections)
            check(mgr.pending_choice and chosen == firewall.choose_auto(detections),
                  "modes: ask without a terminal falls back to auto and stays pending")
            os.environ.pop("FLOD_FIREWALL")
            mgr2 = firewall.FirewallManager()
            with mock.patch.object(mgr2, "_activate", side_effect=lambda n: n), \
                    mock.patch("firewall.detect_all", return_value=detections):
                picked = mgr2.select("list", [usable[0]])
            check(picked == [usable[0]] and not mgr2.pending_choice, "modes: an operator choice is applied and saved")
            request, source = firewall.load_choice()
            check(request["backends"] == [usable[0]] and source == "saved", "modes: the saved choice is read back")
        finally:
            config.FIREWALL_CONFIG_PATH = old
            try:
                os.unlink(path)
            except OSError:
                pass


def bulk_addresses(count):
    pool = [f"198.51.100.{n}" for n in range(1, 255)] + [f"203.0.113.{n}" for n in range(1, 255)]
    return pool[:count]


def latency_checks(name, bulk=400):
    mgr = firewall.FirewallManager()
    if mgr.use([name]) != [name]:
        return check(False, f"{name}: could not be set up")
    mgr.flush()
    start = time.monotonic()
    ok_one = mgr.add(KIND_BLOCK, [TEST_BLOCK], 120)
    one_ms = (time.monotonic() - start) * 1000
    check(ok_one and native_has(name, TEST_BLOCK), f"{name}: one block enforced in {one_ms:.0f} ms")
    ips = bulk_addresses(bulk)
    start = time.monotonic()
    ok_bulk = mgr.add_bulk(KIND_BLOCK, ips, 120) if hasattr(mgr, "add_bulk") else mgr.add(KIND_BLOCK, ips, 120)
    bulk_s = time.monotonic() - start
    held = len(mgr.members(KIND_BLOCK))
    check(ok_bulk and held >= bulk, f"{name}: {bulk} blocks enforced in {bulk_s * 1000:.0f} ms "
                                    f"({bulk / max(bulk_s, 1e-6):.0f} per second), {held} listed")
    print(f"METRIC {name} one_ms={one_ms:.1f} bulk_{bulk}_ms={bulk_s * 1000:.1f}")
    mgr.flush()
    check(not native_has(name, TEST_BLOCK), f"{name}: flush emptied the block list")


def switch_checks(first, second):
    mgr = firewall.FirewallManager()
    mgr.use([first])
    mgr.add(KIND_BLOCK, [TEST_BLOCK], 120)
    check(native_has(first, TEST_BLOCK), f"switch {first} to {second}: block present before the switch")
    mgr.use([second])
    check(not native_has(first, TEST_BLOCK), f"switch {first} to {second}: nothing of {first} is left enforcing")
    check([b.name for b in mgr.active()] == [second], f"switch {first} to {second}: only {second} is active")
    mgr.add(KIND_BLOCK, [TEST_BLOCK], 120)
    check(native_has(second, TEST_BLOCK), f"switch {first} to {second}: {second} enforces after the switch")
    mgr.flush()
    mgr.use([])
    check(not native_has(second, TEST_BLOCK), f"switch {first} to {second}: tear down leaves {second} clean")


def lost_checks(first, second):
    mgr = firewall.FirewallManager()
    mgr.use([first, second])
    backends = {b.name: b for b in mgr.active()}
    if len(backends) != 2:
        return check(False, f"lost {first}: both backends must be active to run this check")

    def dead(argv, **kwargs):
        import subprocess
        return subprocess.CompletedProcess(argv, 127, "", "backend unavailable")

    module = sys.modules[type(backends[first]).__module__]
    with mock.patch.object(module, "run", dead), mock.patch("firewall_base.run", dead):
        ok = mgr.add(KIND_BLOCK, [TEST_BLOCK], 120)
    check(ok, f"lost {first}: a block is still accepted through {second}")
    check(native_has(second, TEST_BLOCK), f"lost {first}: {second} enforces the block")
    with mock.patch.object(module, "run", dead), mock.patch("firewall_base.run", dead):
        mgr.reconcile()
        report = {r["name"]: r for r in mgr.report()["active"]}
    check(report.get(first, {}).get("healthy") is False, f"lost {first}: the status reports it unhealthy")
    check(report.get(second, {}).get("healthy") is True, f"lost {first}: {second} stays healthy")
    mgr.flush()
    mgr.use([])


def multi_checks(names):
    mgr = firewall.FirewallManager()
    active = mgr.use(names)
    check(sorted(active) == sorted(names), f"multi {'+'.join(names)}: all set up ({', '.join(active)})")
    check(mgr.add(KIND_BLOCK, [TEST_BLOCK], 120), "multi: block accepted")
    members = [m["ip"] for m in mgr.members(KIND_BLOCK)]
    check(members.count(TEST_BLOCK) == 1, f"multi: the address is listed once, not once per backend ({members.count(TEST_BLOCK)})")
    holders = [n for n in names if native_has(n, TEST_BLOCK)]
    print(f"INFO  multi: native stores holding the block: {', '.join(holders)}")
    check(mgr.remove(TEST_BLOCK), "multi: one release accepted")
    leftovers = [n for n in names if native_has(n, TEST_BLOCK)]
    check(not leftovers, f"multi: no backend keeps the address after release ({', '.join(leftovers) or 'none'})")
    check(mgr.add(KIND_RATELIMIT, [TEST_RATE], 120), "multi: rate cap accepted")
    check(len(mgr.members(KIND_RATELIMIT)) == 1, "multi: the rate cap is listed once")
    mgr.remove(TEST_RATE)
    mgr.flush()
    mgr.use([])


def main(argv):
    command = argv[1] if len(argv) > 1 else ""
    if command == "backend" and len(argv) > 2:
        backend_checks(argv[2])
    elif command == "latency" and len(argv) > 2:
        latency_checks(argv[2])
    elif command == "switch" and len(argv) > 3:
        switch_checks(argv[2], argv[3])
    elif command == "lost" and len(argv) > 3:
        lost_checks(argv[2], argv[3])
    elif command == "multi" and len(argv) > 2:
        multi_checks(argv[2].split(","))
    elif command == "modes":
        mode_checks()
    elif command == "add" and len(argv) > 4:
        mgr = firewall.FirewallManager()
        mgr.use(argv[2].split(","))
        ok = mgr.add(argv[3], [argv[4]], int(argv[5]) if len(argv) > 5 else 120)
        print("added" if ok else "failed")
        return 0 if ok else 1
    elif command == "remove" and len(argv) > 3:
        mgr = firewall.FirewallManager()
        mgr.use(argv[2].split(","))
        ok = mgr.remove(argv[3])
        print("removed" if ok else "failed")
        return 0 if ok else 1
    else:
        print(__doc__)
        return 2
    print(f"{results['pass']} passed, {results['fail']} failed")
    return 0 if results["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
