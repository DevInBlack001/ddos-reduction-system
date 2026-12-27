"""
firewall_xdp.py: drop blocked addresses in the sensor's XDP program.

The kernel capture backend pins a block map under bpffs. Each entry maps an
IPv4 source address (4 bytes, as on the wire) to an expiry in CLOCK_MONOTONIC
nanoseconds; the XDP program drops a matching packet while the entry is live
and ignores an expired one. This backend only blocks. Rate caps and victim
limits belong to the netfilter backend it runs beside.
"""

import ipaddress
import json
import logging
import os
import time

from firewall_base import FirewallBackend, Detection, KIND_BLOCK, run, tool_present, ip_version

MAP_DIR = os.environ.get("FLOD_BPF_PIN_DIR", "/sys/fs/bpf/flod")
BLOCK_MAP = "block_v4"


def monotonic_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def _key_hex(ip):
    return [f"{b:02x}" for b in ipaddress.IPv4Address(ip).packed]


def _value_hex(expiry_ns):
    return [f"{b:02x}" for b in int(expiry_ns).to_bytes(8, "little")]


class XdpBackend(FirewallBackend):
    name = "xdp"
    label = "XDP block map"
    supports = {KIND_BLOCK}

    @classmethod
    def detect(cls):
        if not tool_present("bpftool"):
            return Detection(cls.name, cls.label, False, "bpftool is not installed", extra=True)
        path = os.path.join(MAP_DIR, BLOCK_MAP)
        if not os.path.exists(path):
            return Detection(cls.name, cls.label, False,
                             "no pinned block map: the sensor is not running the kernel capture backend",
                             extra=True)
        return Detection(cls.name, cls.label, True,
                         "the kernel capture backend pins a block map, so blocked sources drop at XDP",
                         extra=True)

    @property
    def _path(self):
        return os.path.join(MAP_DIR, BLOCK_MAP)

    def _identity(self):
        try:
            return os.stat(self._path).st_ino
        except OSError:
            return None

    def _setup(self):
        self._pinned = self._identity()
        return self._pinned is not None

    def _hooks_ok(self):
        # A sensor restart pins a new, empty map at the same path, so a
        # changed identity means the blocks have to be written again.
        return self._identity() is not None and self._identity() == getattr(self, "_pinned", None)

    def _add(self, kind, ips, duration):
        expiry = monotonic_ns() + int(duration) * 1_000_000_000
        done = 0
        for ip in ips:
            if ip_version(ip) != 4:
                continue
            res = run(["bpftool", "map", "update", "pinned", self._path,
                       "key", "hex", *_key_hex(ip), "value", "hex", *_value_hex(expiry), "any"])
            if res.returncode == 0:
                done += 1
            else:
                self.last_error = (res.stderr or "").strip()
                logging.error(f"[-] XDP block of {ip} failed: {self.last_error}")
        return done > 0

    def _remove(self, ip):
        if ip_version(ip) != 4:
            return False
        res = run(["bpftool", "map", "delete", "pinned", self._path, "key", "hex", *_key_hex(ip)])
        return res.returncode == 0

    def _dump(self):
        res = run(["bpftool", "-j", "map", "dump", "pinned", self._path])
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
        res = run(["bpftool", "-j", "map", "show", "pinned", self._path])
        try:
            info = json.loads(res.stdout or "{}")
            return [("xdp_block", len(self._dump()), int(info.get("max_entries", 0)))]
        except ValueError:
            return []

    def _flush(self):
        for entry in self._dump():
            try:
                key = [f"{int(b, 16):02x}" for b in entry["key"]]
            except (KeyError, ValueError, TypeError):
                continue
            run(["bpftool", "map", "delete", "pinned", self._path, "key", "hex", *key])
        return not self._dump()

    def reconcile(self):
        now = monotonic_ns()
        for entry in self._dump():
            try:
                value = int.from_bytes(bytes(int(b, 16) for b in entry["value"]), "little")
                if value <= now:
                    run(["bpftool", "map", "delete", "pinned", self._path, "key", "hex",
                         *[f"{int(b, 16):02x}" for b in entry["key"]]])
            except (KeyError, ValueError, TypeError):
                continue
        return super().reconcile()
