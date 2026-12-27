"""
firewall_base.py: the interface every enforcement backend implements, the
command runner they share, and the ledger that lets a backend restore its
entries after the host firewall reloads.

A backend turns four requests into firewall state: block an address, cap an
address, cap traffic toward a victim, and report what is enforced. Policy
(who may be blocked, for how long, why) stays in enforcement.py.
"""

import ipaddress
import logging
import shutil
import subprocess
import threading
import time

KIND_BLOCK = "block"
KIND_RATELIMIT = "ratelimit"
KINDS = (KIND_BLOCK, KIND_RATELIMIT)

# Fraction used by capacity warnings, shared with the ipset monitor.
VICTIM_LIMIT_COMMENT = "flod-victim-limit"


def resolve_binary(name):
    """Absolute path of a known tool, or the bare name when it is not installed
    so a missing tool fails as a missing tool."""
    return shutil.which(name) or name


def run(argv, input_text=None, timeout=20):
    """Run one command without a shell. A missing binary or a timeout becomes a
    result with a nonzero return code, never an exception."""
    argv = [resolve_binary(argv[0])] + list(argv[1:])
    try:
        return subprocess.run(argv, input=input_text, capture_output=True,
                              text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(argv, 127, "", str(exc))


def tool_present(name):
    return shutil.which(name) is not None


def ip_version(text):
    try:
        return ipaddress.ip_address(str(text).strip()).version
    except ValueError:
        return 0


class Detection:
    """What detection found for one backend on this host."""

    def __init__(self, name, label, available, reason, managed_by=None, extra=False):
        self.name = name
        self.label = label
        self.available = available
        self.reason = reason
        self.managed_by = managed_by
        self.extra = extra

    def as_dict(self):
        return {"name": self.name, "label": self.label, "available": self.available,
                "reason": self.reason, "managed_by": self.managed_by, "extra": self.extra}


class FirewallBackend:
    """Base class. Subclasses implement the underscore methods; the public
    methods keep the ledger and the failure accounting the same everywhere."""

    name = ""
    label = ""
    # Kinds of action the backend can enforce. A backend that cannot cap
    # traffic (the XDP block path) lists only what it does.
    supports = {KIND_BLOCK, KIND_RATELIMIT, "victim"}

    def __init__(self):
        self._ledger = {KIND_BLOCK: {}, KIND_RATELIMIT: {}}
        self._lock = threading.Lock()
        self.ratelimit_pps = 50
        self.last_error = ""
        self.restores = 0

    # detection

    @classmethod
    def detect(cls):
        raise NotImplementedError

    # subclass hooks

    def _setup(self):
        """Create sets and hooks. Idempotent. Returns True when enforcing."""
        raise NotImplementedError

    def _hooks_ok(self):
        raise NotImplementedError

    def _add(self, kind, ips, duration):
        raise NotImplementedError

    def _remove(self, ip):
        raise NotImplementedError

    def _members(self, kind):
        raise NotImplementedError

    def _capacity(self):
        return []

    def _set_ratelimit(self, old_pps, new_pps):
        return True

    def _limit_victim(self, victim_ip, pps):
        return False

    def _release_victim(self, victim_ip, pps):
        return False

    def _victim_dropped(self, victim_ip):
        return 0

    def _clear_stale_victim_limits(self):
        return None

    def _teardown(self):
        return None

    def _flush(self):
        """Empty every block and rate cap entry. Hooks stay in place."""
        return False

    # public interface

    def flush(self):
        try:
            ok = bool(self._flush())
        except Exception as exc:
            self.last_error = str(exc)
            return False
        with self._lock:
            for table in self._ledger.values():
                table.clear()
        return ok

    def setup(self, ratelimit_pps):
        self.ratelimit_pps = ratelimit_pps
        try:
            ok = bool(self._setup())
        except Exception as exc:
            self.last_error = str(exc)
            logging.warning(f"[-] {self.label}: setup failed: {exc}")
            return False
        if ok:
            self._clear_stale_victim_limits()
        return ok

    def add(self, kind, ips, duration):
        """Enforce `kind` on every address. True when the backend accepted it."""
        if kind not in self.supports or not ips:
            return False
        try:
            ok = bool(self._add(kind, list(ips), int(duration)))
        except Exception as exc:
            self.last_error = str(exc)
            logging.error(f"[-] {self.label}: could not {kind} {len(ips)} address(es): {exc}")
            return False
        if ok:
            expiry = time.time() + int(duration)
            with self._lock:
                for ip in ips:
                    self._ledger[kind][ip] = expiry
        return ok

    def remove(self, ip):
        try:
            ok = bool(self._remove(ip))
        except Exception as exc:
            self.last_error = str(exc)
            logging.error(f"[-] {self.label}: could not release {ip}: {exc}")
            return False
        with self._lock:
            for table in self._ledger.values():
                table.pop(ip, None)
        return ok

    def members(self, kind):
        try:
            return self._members(kind)
        except Exception:
            return []

    def capacity(self):
        try:
            return self._capacity()
        except Exception:
            return []

    def set_ratelimit(self, old_pps, new_pps):
        self.ratelimit_pps = new_pps
        return self._set_ratelimit(old_pps, new_pps)

    def limit_victim(self, victim_ip, pps):
        return "victim" in self.supports and bool(self._limit_victim(victim_ip, pps))

    def release_victim(self, victim_ip, pps):
        return "victim" in self.supports and bool(self._release_victim(victim_ip, pps))

    def victim_dropped(self, victim_ip):
        return self._victim_dropped(victim_ip) if "victim" in self.supports else 0

    def teardown(self):
        """Empty this backend's entries and remove its hooks. Called when the
        operator switches to another backend, so nothing is left behind."""
        try:
            self._flush()
            with self._lock:
                self._ledger.clear()
        except Exception as exc:
            logging.warning(f"[-] {self.label}: could not empty entries on teardown: {exc}")
        try:
            self._teardown()
        except Exception as exc:
            logging.warning(f"[-] {self.label}: teardown failed: {exc}")

    def reconcile(self):
        """Re-check the hook and put back what a firewall reload removed.

        Called on a timer. Returns True when something had to be restored.
        """
        try:
            healthy = self._hooks_ok()
        except Exception:
            healthy = False
        now = time.time()
        with self._lock:
            for table in self._ledger.values():
                for ip in [i for i, exp in table.items() if exp <= now]:
                    table.pop(ip, None)
        if healthy:
            return False
        logging.warning(f"[!] {self.label}: enforcement hook missing, restoring it.")
        if not self.setup(self.ratelimit_pps):
            return False
        self.restores += 1
        with self._lock:
            pending = {kind: dict(table) for kind, table in self._ledger.items()}
        for kind, table in pending.items():
            by_left = {}
            for ip, expiry in table.items():
                by_left.setdefault(max(1, int(expiry - now)), []).append(ip)
            for left, ips in by_left.items():
                self._add(kind, ips, left)
        return True

    def status(self):
        healthy = False
        try:
            healthy = bool(self._hooks_ok())
        except Exception:
            pass
        return {"name": self.name, "label": self.label, "healthy": healthy,
                "supports": sorted(self.supports), "restores": self.restores,
                "last_error": self.last_error}
