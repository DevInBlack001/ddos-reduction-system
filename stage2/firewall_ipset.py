"""
firewall_ipset.py: ipset sets matched from iptables rules.

One implementation serves three backends. `ipset` uses the host's iptables as
it is, `iptables-nft` names the nf_tables flavour explicitly so the right
binary is called, and `ufw` hooks into ufw's own before chains so its reloads
keep the rules.
"""

import logging
import re

from firewall_base import (
    FirewallBackend, Detection, KIND_BLOCK, KIND_RATELIMIT, VICTIM_LIMIT_COMMENT,
    run, tool_present,
)

BLOCK_SET = "ddos_blocklist"
RATE_SET = "ddos_ratelimit"
_SET_FOR = {KIND_BLOCK: BLOCK_SET, KIND_RATELIMIT: RATE_SET}


def iptables_flavour(binary="iptables"):
    """'nf_tables', 'legacy' or None, from the version banner."""
    result = run([binary, "--version"], timeout=5)
    if result.returncode != 0:
        return None
    text = result.stdout or ""
    if "nf_tables" in text:
        return "nf_tables"
    if "legacy" in text:
        return "legacy"
    return "legacy"


class IpsetBackend(FirewallBackend):
    name = "ipset"
    label = "ipset with iptables"
    iptables = "iptables"
    chains = ("INPUT", "FORWARD")
    set_maxelem = 65536

    _resolved = None

    @classmethod
    def _binary(cls):
        """The iptables binary the legacy backend calls: the system one when it
        is the legacy flavour, else iptables-legacy by name when installed."""
        flavour = iptables_flavour("iptables")
        if flavour == "legacy":
            return "iptables"
        if flavour == "nf_tables" and tool_present("iptables-legacy"):
            return "iptables-legacy"
        return None

    def _bin(self):
        """Binary for this instance. Resolved on first use, so building a
        backend runs no command."""
        if type(self) is not IpsetBackend:
            return self.iptables
        if IpsetBackend._resolved is None:
            IpsetBackend._resolved = self._binary() or "iptables"
        return IpsetBackend._resolved

    @classmethod
    def detect(cls):
        if not tool_present("ipset"):
            return Detection(cls.name, cls.label, False, "ipset is not installed")
        if not tool_present(cls.iptables):
            return Detection(cls.name, cls.label, False, f"{cls.iptables} is not installed")
        if cls is IpsetBackend:
            binary = cls._binary()
            if binary is None:
                return Detection(cls.name, cls.label, False,
                                 "iptables is the nf_tables flavour and iptables-legacy is not installed, "
                                 "the iptables-nft backend covers it")
            return Detection(cls.name, cls.label, True, f"ipset with {binary} (legacy tables)")
        return cls._detect_flavour(iptables_flavour(cls.iptables))

    @classmethod
    def _detect_flavour(cls, flavour):
        if flavour is None:
            return Detection(cls.name, cls.label, False, f"{cls.iptables} did not answer")
        return Detection(cls.name, cls.label, True, "ipset and iptables present")

    # rules

    def _block_rule(self, chain):
        return [chain, "-m", "set", "--match-set", BLOCK_SET, "src", "-j", "DROP"]

    def _rate_rule(self, chain, pps):
        return [chain, "-m", "set", "--match-set", RATE_SET, "src",
                "-m", "hashlimit", "--hashlimit-above", f"{pps}/sec",
                "--hashlimit-burst", "20", "--hashlimit-name", "ddoslimit",
                "--hashlimit-mode", "srcip", "-j", "DROP"]

    def _ipt(self, *args):
        return run([self._bin(), "-w", "2", *args])

    def _ensure(self, rule):
        if self._ipt("-C", *rule).returncode == 0:
            return True
        return self._ipt("-I", *rule).returncode == 0

    def _chain_exists(self, chain):
        return chain in ("INPUT", "FORWARD") or self._ipt("-nL", chain).returncode == 0

    def _hook_chains(self):
        return [c for c in self.chains if self._chain_exists(c)]

    # backend hooks

    def _setup(self):
        for name in (BLOCK_SET, RATE_SET):
            run(["ipset", "create", name, "hash:ip", "timeout", "3600"])
            logging.info(f"[+] Kernel ipset '{name}' verified/created.")
        ok = True
        for chain in self._hook_chains():
            ok = self._ensure(self._block_rule(chain)) and ok
            ok = self._ensure(self._rate_rule(chain, self.ratelimit_pps)) and ok
            logging.info(f"[+] Linked FLOD sets to {self.iptables} {chain}.")
        return ok and bool(self._hook_chains())

    def _hooks_ok(self):
        chains = self._hook_chains()
        if not chains:
            return False
        for chain in chains:
            if self._ipt("-C", *self._block_rule(chain)).returncode != 0:
                return False
            if self._ipt("-C", *self._rate_rule(chain, self.ratelimit_pps)).returncode != 0:
                return False
        return True

    def _add(self, kind, ips, duration):
        name = _SET_FOR[kind]
        if len(ips) == 1:
            res = run(["ipset", "add", name, ips[0], "timeout", str(duration), "-exist"])
        else:
            script = "".join(f"add {name} {ip} timeout {duration} -exist\n" for ip in ips)
            res = run(["ipset", "restore", "-exist"], input_text=script)
        if res.returncode != 0:
            self.last_error = (res.stderr or "").strip()
            logging.error(f"[-] ipset {kind} failed: {self.last_error}")
        return res.returncode == 0

    def add_many(self, kind, ips, duration):
        """Bulk form: always one ipset restore, however many addresses."""
        name = _SET_FOR[kind]
        script = "".join(f"add {name} {ip} timeout {duration} -exist\n" for ip in ips)
        res = run(["ipset", "restore", "-exist"], input_text=script)
        if res.returncode != 0:
            self.last_error = (res.stderr or "").strip()
            logging.error(f"[-] Failed to {kind} {len(ips)} addresses: {self.last_error}")
            return False
        import time
        expiry = time.time() + duration
        with self._lock:
            for ip in ips:
                self._ledger[kind][ip] = expiry
        return True

    def _remove(self, ip):
        first = run(["ipset", "del", BLOCK_SET, ip])
        second = run(["ipset", "del", RATE_SET, ip])
        if first.returncode != 0 and second.returncode != 0:
            self.last_error = f"{(first.stderr or '').strip()} / {(second.stderr or '').strip()}"
        return first.returncode == 0 or second.returncode == 0

    def _members(self, kind):
        res = run(["ipset", "list", _SET_FOR[kind]])
        if res.returncode != 0:
            return []
        lines = res.stdout.split("\n")
        try:
            start = next(i for i, line in enumerate(lines) if line.startswith("Members:"))
        except StopIteration:
            return []
        members = []
        for line in lines[start + 1:]:
            parts = line.strip().split()
            if not parts:
                continue
            if len(parts) >= 3 and parts[1] == "timeout":
                members.append({"ip": parts[0], "remaining_seconds": int(parts[2])})
            else:
                members.append({"ip": parts[0], "remaining_seconds": 3600})
        return members

    def _capacity(self):
        found = []
        for name in (BLOCK_SET, RATE_SET):
            res = run(["ipset", "list", name])
            if res.returncode != 0:
                continue
            maxelem, entries = self.set_maxelem, 0
            for line in res.stdout.splitlines():
                tokens = line.split()
                if "maxelem" in tokens:
                    try:
                        maxelem = int(tokens[tokens.index("maxelem") + 1])
                    except (ValueError, IndexError):
                        pass
                elif line.startswith("Number of entries:"):
                    try:
                        entries = int(line.split(":")[-1].strip())
                    except ValueError:
                        pass
            found.append((name, entries, maxelem))
        return found

    def _set_ratelimit(self, old_pps, new_pps):
        if old_pps == new_pps:
            return True
        for chain in self._hook_chains():
            self._ipt("-D", *self._rate_rule(chain, old_pps))
            self._ensure(self._rate_rule(chain, new_pps))
        logging.warning(f"[+] Updated ddos_ratelimit hashlimit cap: {old_pps}/sec -> {new_pps}/sec")
        return True

    # victim limit

    def _victim_rule(self, action, victim_ip, pps, chain):
        return [self._bin(), action, chain, "-d", victim_ip, "-m", "hashlimit",
                "--hashlimit-above", f"{pps}/sec", "--hashlimit-burst", str(max(20, pps // 10)),
                "--hashlimit-mode", "dstip", "--hashlimit-name", "flodvictim",
                "-m", "comment", "--comment", VICTIM_LIMIT_COMMENT, "-j", "DROP"]

    def _limit_victim(self, victim_ip, pps):
        ok = True
        for chain in self._hook_chains():
            ok = run(self._victim_rule("-I", victim_ip, pps, chain)).returncode == 0 and ok
        if not ok:
            self._release_victim(victim_ip, pps)
        return ok

    def _release_victim(self, victim_ip, pps):
        for chain in self._hook_chains():
            run(self._victim_rule("-D", victim_ip, pps, chain))
        return True

    def _victim_dropped(self, victim_ip):
        total = 0
        for chain in self._hook_chains():
            listing = run([self._bin(), "-w", "2", "-nvxL", chain])
            for line in listing.stdout.splitlines():
                fields = line.split()
                if (VICTIM_LIMIT_COMMENT in line and len(fields) > 8
                        and fields[8] == victim_ip and fields[0].isdigit()):
                    total += int(fields[0])
        return total

    def _clear_stale_victim_limits(self):
        for chain in self._hook_chains():
            listing = run([self._bin(), "-S", chain])
            for line in listing.stdout.splitlines():
                if VICTIM_LIMIT_COMMENT in line and line.startswith("-A "):
                    parts = line.replace('"', "").split()
                    run([self._bin(), "-D", chain] + parts[2:])

    def _teardown(self):
        self._clear_stale_victim_limits()
        for chain in self._hook_chains():
            self._ipt("-D", *self._block_rule(chain))
            self._ipt("-D", *self._rate_rule(chain, self.ratelimit_pps))

    def _flush(self):
        results = [run(["ipset", "flush", name]).returncode == 0 for name in (BLOCK_SET, RATE_SET)]
        return all(results)


class IptablesNftBackend(IpsetBackend):
    name = "iptables-nft"
    label = "iptables-nft with ipset"
    iptables = "iptables-nft"

    @classmethod
    def detect(cls):
        if not tool_present("ipset"):
            return Detection(cls.name, cls.label, False, "ipset is not installed")
        if not tool_present("iptables-nft"):
            return Detection(cls.name, cls.label, False, "iptables-nft is not installed")
        return Detection(cls.name, cls.label, True,
                         "iptables-nft and ipset present (the compatibility layer is called by name)")


class UfwBackend(IpsetBackend):
    name = "ufw"
    label = "ufw (ipset in its before chains)"
    chains = ("ufw-before-input", "ufw-before-forward")

    @classmethod
    def detect(cls):
        if not tool_present("ufw"):
            return Detection(cls.name, cls.label, False, "ufw is not installed")
        if not tool_present("ipset"):
            return Detection(cls.name, cls.label, False, "ipset is not installed")
        res = run(["ufw", "status"], timeout=8)
        active = res.returncode == 0 and re.search(r"Status:\s*active", res.stdout or "") is not None
        if not active:
            return Detection(cls.name, cls.label, False, "ufw is installed but not active",
                             managed_by=None)
        return Detection(cls.name, cls.label, True,
                         "ufw is active, rules go into its before chains and are restored after a reload",
                         managed_by="ufw")

    def __init__(self):
        super().__init__()
        self.iptables = "iptables"

    def _hook_chains(self):
        # An inactive ufw has no before chains, so there is nothing to hook.
        return [c for c in self.chains if self._ipt("-nL", c).returncode == 0]
