"""
firewall_xdp.py: drop blocked addresses in the sensor's XDP program.

The kernel capture backend loads a hash map named BLOCK_V4. Each entry maps
an IPv4 source address (4 bytes, as on the wire) to an expiry in
CLOCK_MONOTONIC nanoseconds; the XDP program drops a counted packet from that
source while the entry is live and ignores an expired one. Stage 2 runs as root
and finds the map by name through bpftool, so nothing is pinned and the
unprivileged sensor needs no filesystem access for it.

This backend only blocks. Rate caps and victim limits belong to the netfilter
backend it runs beside. A sensor restart creates a new map with a new id, which
the health check reports so the ledger is written back.
"""

import ipaddress
import json
import logging
import time

from firewall_base import FirewallBackend, Detection, KIND_BLOCK, run, tool_present, ip_version

BLOCK_MAP = "BLOCK_V4"


def monotonic_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def _key_hex(ip):
    return [f"{b:02x}" for b in ipaddress.IPv4Address(ip).packed]


def _value_hex(expiry_ns):
    return [f"{b:02x}" for b in int(expiry_ns).to_bytes(8, "little")]


def find_map_id(name=BLOCK_MAP):
    """Id of the loaded map called `name`, or None."""
    res = run(["bpftool", "-j", "map", "show"])
    if res.returncode != 0:
        return None
    try:
        maps = json.loads(res.stdout or "[]")
    except ValueError:
        return None
    for entry in maps:
        if entry.get("name") == name and entry.get("type") == "hash":
            return entry.get("id")
    return None


class XdpBackend(FirewallBackend):
    name = "xdp"
    label = "XDP block map"
    supports = {KIND_BLOCK}

    def __init__(self):
        super().__init__()
        self._map_id = None

    @classmethod
    def detect(cls):
        if not tool_present("bpftool"):
            return Detection(cls.name, cls.label, False, "bpftool is not installed", extra=True)
        if find_map_id() is None:
            return Detection(cls.name, cls.label, False,
                             "no block map is loaded: the sensor is not running the kernel capture backend "
                             "with a current object", extra=True)
        return Detection(cls.name, cls.label, True,
                         "the kernel capture backend loads a block map, so blocked sources drop at XDP",
                         extra=True)

    def _ref(self):
        return ["id", str(self._map_id)]

    def _setup(self):
        self._map_id = find_map_id()
        return self._map_id is not None

    def _hooks_ok(self):
        # A sensor restart loads a new, empty map under a new id, so a changed
        # id means the blocks have to be written again.
        current = find_map_id()
        return current is not None and current == self._map_id

    def _add(self, kind, ips, duration):
        if self._map_id is None and not self._setup():
            return False
        expiry = monotonic_ns() + int(duration) * 1_000_000_000
        done = 0
        for ip in ips:
            if ip_version(ip) != 4:
                continue
            res = run(["bpftool", "map", "update", *self._ref(),
                       "key", "hex", *_key_hex(ip), "value", "hex", *_value_hex(expiry), "any"])
            if res.returncode == 0:
                done += 1
            else:
                self.last_error = (res.stderr or "").strip()
                logging.error(f"[-] XDP block of {ip} failed: {self.last_error}")
        return done > 0

    def _remove(self, ip):
        if ip_version(ip) != 4 or self._map_id is None:
            return False
        res = run(["bpftool", "map", "delete", *self._ref(), "key", "hex", *_key_hex(ip)])
        return res.returncode == 0

    def _dump(self):
        if self._map_id is None:
            return []
        res = run(["bpftool", "-j", "map", "dump", *self._ref()])
        if res.returncode != 0:
            return []
        try:
            return json.loads(res.stdout or "[]")
        except ValueError:
            return []

    def _members(self, kind):
        if kind != KIND_BLOCK:
            return []
        now = monotonic_ns()
        members = []
        for entry in self._dump():
            try:
                key = bytes(int(b, 16) for b in entry["key"])
                value = int.from_bytes(bytes(int(b, 16) for b in entry["value"]), "little")
            except (KeyError, ValueError, TypeError):
                continue
            left = (value - now) // 1_000_000_000
            if left > 0:
                members.append({"ip": str(ipaddress.IPv4Address(key)), "remaining_seconds": int(left)})
        return members

    def _capacity(self):
        if self._map_id is None:
            return []
        res = run(["bpftool", "-j", "map", "show", *self._ref()])
        try:
            info = json.loads(res.stdout or "{}")
            return [("xdp_block", len(self._dump()), int(info.get("max_entries", 0)))]
        except ValueError:
            return []

    def _flush(self):
        if self._map_id is None and not self._setup():
            return False
        for entry in self._dump():
            try:
                key = [f"{int(b, 16):02x}" for b in entry["key"]]
            except (KeyError, ValueError, TypeError):
                continue
            run(["bpftool", "map", "delete", *self._ref(), "key", "hex", *key])
        return not self._dump()

    def reconcile(self):
        now = monotonic_ns()
        for entry in self._dump():
            try:
                value = int.from_bytes(bytes(int(b, 16) for b in entry["value"]), "little")
                if value <= now:
                    run(["bpftool", "map", "delete", *self._ref(), "key", "hex",
                         *[f"{int(b, 16):02x}" for b in entry["key"]]])
            except (KeyError, ValueError, TypeError):
                continue
        return super().reconcile()
