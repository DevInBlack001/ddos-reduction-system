"""
firewall_firewalld.py: blocks through firewalld's own objects.

Blocked addresses live in a firewalld ipset bound as a source of the `drop`
zone, which is the supported way to drop an address set and shows up in
`firewall-cmd`. firewalld has no per source rate cap, and it rejects entry
changes on an ipset that has a timeout, so two things differ from the other
backends:

- Rate caps and victim limits go to FLOD's own nftables table, which firewalld
  does not manage. The backend needs nft for those and reports it.
- Entry lifetimes are tracked here and expired by `reconcile()`.
"""

import logging
import os
import tempfile
import time

from firewall_base import (
    FirewallBackend, Detection, KIND_BLOCK, KIND_RATELIMIT, run, tool_present, ip_version,
)
from firewall_nft import NftBackend

IPSET = "ddos_blocklist"
DEFAULT_TIMEOUT = 3600
SET_MAXELEM = 65536


def _cmd(*args):
    return run(["firewall-cmd", *args])


class FirewalldBackend(FirewallBackend):
    name = "firewalld"
    label = "firewalld"

    def __init__(self):
        super().__init__()
        self._limits = NftBackend()
        self._expiry = {}

    @classmethod
    def detect(cls):
        if not tool_present("firewall-cmd"):
            return Detection(cls.name, cls.label, False, "firewall-cmd is not installed")
        res = _cmd("--state")
        if res.returncode != 0:
            return Detection(cls.name, cls.label, False, "firewalld is installed but not running")
        if not tool_present("nft"):
            return Detection(cls.name, cls.label, False,
                             "per source rate caps need nft, which is not installed", managed_by="firewalld")
        return Detection(cls.name, cls.label, True,
                         "firewalld is running: blocks use its ipset in the drop zone, rate caps use a FLOD nftables table",
                         managed_by="firewalld")

    def _ipset_exists(self):
        res = _cmd("--permanent", "--get-ipsets")
        return IPSET in (res.stdout or "").split()

    def _bound(self):
        res = _cmd("--zone=drop", "--list-sources")
        return f"ipset:{IPSET}" in (res.stdout or "").split()

    def _ipset_has_timeout(self):
        res = _cmd("--permanent", f"--info-ipset={IPSET}")
        return "timeout=" in (res.stdout or "")

    def _setup(self):
        created = False
        if self._ipset_exists() and self._ipset_has_timeout():
            # firewalld refuses entry changes on a timeout ipset and drops them
            # silently, so an ipset made that way is replaced.
            _cmd("--permanent", "--zone=drop", f"--remove-source=ipset:{IPSET}")
            _cmd("--permanent", f"--delete-ipset={IPSET}")
            _cmd("--reload")
        if not self._ipset_exists():
            res = _cmd("--permanent", f"--new-ipset={IPSET}", "--type=hash:ip",
                       f"--option=maxelem={SET_MAXELEM}")
            if res.returncode != 0:
                self.last_error = (res.stderr or "").strip()
                return False
            created = True
        if f"ipset:{IPSET}" not in (_cmd("--permanent", "--zone=drop", "--list-sources").stdout or "").split():
            _cmd("--permanent", "--zone=drop", f"--add-source=ipset:{IPSET}")
            created = True
        if created:
            # New permanent objects reach the runtime only through a reload.
            logging.info("[+] firewalld: reloading once to activate the FLOD ipset.")
            _cmd("--reload")
        if not self._bound():
            _cmd("--zone=drop", f"--add-source=ipset:{IPSET}")
        return self._bound() and self._limits.setup(self.ratelimit_pps)

    def _hooks_ok(self):
        if not (self._bound() and self._limits._hooks_ok()):
            return False
        # A reload keeps the binding but empties the runtime ipset.
        if self._expiry:
            present = set((_cmd(f"--ipset={IPSET}", "--get-entries").stdout or "").split())
            now = time.time()
            if any(ip not in present for ip, exp in self._expiry.items() if exp > now):
                return False
        return True

    def _entry_file(self, ips):
        handle, path = tempfile.mkstemp(prefix="flod-fw-", suffix=".txt")
        with os.fdopen(handle, "w") as out:
            out.write("".join(f"{ip}\n" for ip in ips))
        return path

    def _add(self, kind, ips, duration):
        if kind == KIND_RATELIMIT:
            return self._limits._add(kind, ips, duration)
        ips = [ip for ip in ips if ip_version(ip) == 4]
        if not ips:
            return False
        path = self._entry_file(ips)
        try:
            res = _cmd(f"--ipset={IPSET}", f"--add-entries-from-file={path}")
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass
        if res.returncode != 0 and "ALREADY_ENABLED" not in (res.stderr or ""):
            self.last_error = (res.stderr or "").strip()
            logging.error(f"[-] firewalld block failed: {self.last_error}")
            return False
        present = set((_cmd(f"--ipset={IPSET}", "--get-entries").stdout or "").split())
        stored = [ip for ip in ips if ip in present]
        if not stored:
            self.last_error = "firewalld accepted the entries but the ipset does not list them"
            logging.error(f"[-] firewalld block failed: {self.last_error}")
            return False
        expiry = time.time() + duration
        for ip in stored:
            self._expiry[ip] = expiry
        return True

    def _remove(self, ip):
        removed = False
        if ip_version(ip) == 4:
            res = _cmd(f"--ipset={IPSET}", f"--remove-entry={ip}")
            removed = res.returncode == 0
            self._expiry.pop(ip, None)
        return self._limits._remove(ip) or removed

    def reconcile(self):
        now = time.time()
        for ip in [i for i, exp in self._expiry.items() if exp <= now]:
            _cmd(f"--ipset={IPSET}", f"--remove-entry={ip}")
            self._expiry.pop(ip, None)
        return super().reconcile()

    def _members(self, kind):
        if kind == KIND_RATELIMIT:
            return self._limits._members(kind)
        res = _cmd(f"--ipset={IPSET}", "--get-entries")
        now = time.time()
        return [{"ip": ip, "remaining_seconds": max(0, int(self._expiry.get(ip, now + DEFAULT_TIMEOUT) - now))}
                for ip in (res.stdout or "").split()]

    def _capacity(self):
        return [("ddos_blocklist", len(self._members(KIND_BLOCK)), 65536)] + [
            c for c in self._limits._capacity() if c[0] == "ddos_ratelimit"]

    def _set_ratelimit(self, old_pps, new_pps):
        self._limits.ratelimit_pps = new_pps
        return self._limits._set_ratelimit(old_pps, new_pps)

    def _limit_victim(self, victim_ip, pps):
        return self._limits._limit_victim(victim_ip, pps)

    def _release_victim(self, victim_ip, pps):
        return self._limits._release_victim(victim_ip, pps)

    def _victim_dropped(self, victim_ip):
        return self._limits._victim_dropped(victim_ip)

    def _clear_stale_victim_limits(self):
        self._limits._clear_stale_victim_limits()

    def _flush(self):
        entries = (_cmd(f"--ipset={IPSET}", "--get-entries").stdout or "").split()
        for ip in entries:
            _cmd(f"--ipset={IPSET}", f"--remove-entry={ip}")
        self._expiry.clear()
        return self._limits._flush()

    def _teardown(self):
        _cmd("--zone=drop", f"--remove-source=ipset:{IPSET}")
        _cmd("--permanent", "--zone=drop", f"--remove-source=ipset:{IPSET}")
        self._limits._teardown()
