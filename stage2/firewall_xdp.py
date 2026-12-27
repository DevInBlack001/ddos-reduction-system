"""
firewall_xdp.py: drop blocked addresses in the sensor's XDP program.

The kernel capture backend loads a hash map named BLOCK_V4. Each entry maps
an IPv4 source address (4 bytes, as on the wire) to an expiry in
CLOCK_MONOTONIC nanoseconds; the XDP program drops a counted packet from that
source while the entry is live and ignores an expired one.

The sensor runs as an unprivileged account, so root pins the map after each
sensor start (scripts/pin-block-map.sh, run by the unit's ExecStartPost) into
a directory only root can use. This backend opens that pin. Looking maps up by
id would need CAP_SYS_ADMIN, which Stage 2 does not have.

This backend only blocks. Rate caps and victim limits belong to the netfilter
backend it runs beside. A sensor restart pins a new map, which the health
check reports so the ledger is written back.
"""

import ipaddress
import json
import logging
import os
import tempfile
import time

from firewall_base import FirewallBackend, Detection, KIND_BLOCK, run, tool_present, ip_version

PIN_DIR = os.environ.get("FLOD_BPF_PIN_DIR", "/sys/fs/bpf/flod")
PIN_NAME = "block_v4"


def monotonic_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def _key_hex(ip):
    return [f"{b:02x}" for b in ipaddress.IPv4Address(ip).packed]


def _value_hex(expiry_ns):
    return [f"{b:02x}" for b in int(expiry_ns).to_bytes(8, "little")]


def pin_path():
    return os.path.join(PIN_DIR, PIN_NAME)


def pin_identity():
    """Inode of the pinned map, which changes when the sensor restarts."""
    try:
        return os.stat(pin_path()).st_ino
    except OSError:
        return None


class XdpBackend(FirewallBackend):
    name = "xdp"
    label = "XDP block map"
    supports = {KIND_BLOCK}

    def __init__(self):
        super().__init__()
        self._pinned = None

    @classmethod
    def detect(cls):
        if not tool_present("bpftool"):
            return Detection(cls.name, cls.label, False, "bpftool is not installed", extra=True)
        if pin_identity() is None:
            return Detection(cls.name, cls.label, False,
                             "no pinned block map: the sensor is not running the kernel capture backend "
                             "with a current object", extra=True)
        return Detection(cls.name, cls.label, True,
                         "the kernel capture backend loads a block map, so blocked sources drop at XDP",
                         extra=True)

    def _ref(self):
        return ["pinned", pin_path()]

    def _setup(self):
        self._pinned = pin_identity()
        return self._pinned is not None

    def _hooks_ok(self):
        # A sensor restart pins a new, empty map, so a changed identity means
        # the blocks have to be written again.
        current = pin_identity()
        return current is not None and current == self._pinned

    def _add(self, kind, ips, duration):
        if self._pinned is None and not self._setup():
            return False
        expiry = monotonic_ns() + int(duration) * 1_000_000_000
        v4 = [ip for ip in ips if ip_version(ip) == 4]
        if len(v4) > 1 and self._add_batch(v4, expiry):
            return True
        done = 0
        for ip in v4:
            res = run(["bpftool", "map", "update", *self._ref(),
                       "key", "hex", *_key_hex(ip), "value", "hex", *_value_hex(expiry), "any"])
            if res.returncode == 0:
                done += 1
            else:
                self.last_error = (res.stderr or "").strip()
                logging.error(f"[-] XDP block of {ip} failed: {self.last_error}")
        return done > 0

    def _add_batch(self, ips, expiry):
        """One bpftool call for many addresses. False when it fails, so the
        caller can fall back to one call per address."""
        handle, path = tempfile.mkstemp(prefix="flod-xdp-", suffix=".batch")
        try:
            with os.fdopen(handle, "w") as out:
                for ip in ips:
                    out.write(" ".join(["map", "update", *self._ref(), "key", "hex", *_key_hex(ip),
                                        "value", "hex", *_value_hex(expiry), "any"]) + "\n")
            res = run(["bpftool", "batch", "file", path], timeout=60)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        if res.returncode != 0:
            self.last_error = (res.stderr or "").strip()
            return False
        return True

    def _remove(self, ip):
        if ip_version(ip) != 4 or pin_identity() is None:
            return False
        res = run(["bpftool", "map", "delete", *self._ref(), "key", "hex", *_key_hex(ip)])
        return res.returncode == 0

    def _dump(self):
        if pin_identity() is None:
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
        if pin_identity() is None:
            return []
        res = run(["bpftool", "-j", "map", "show", *self._ref()])
        try:
            info = json.loads(res.stdout or "{}")
            return [("xdp_block", len(self._dump()), int(info.get("max_entries", 0)))]
        except ValueError:
            return []

    def _flush(self):
        if self._pinned is None and not self._setup():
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
