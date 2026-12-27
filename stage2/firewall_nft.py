"""
firewall_nft.py: native nftables sets in a table of FLOD's own.

The table is `inet flod`, hooked ahead of the filter chains other tools use
(priority -10). Because it is a separate table, firewalld and ufw reloads do
not rewrite it, and the hook is re-checked on a timer anyway.
"""

import json
import logging

from firewall_base import (
    FirewallBackend, Detection, KIND_BLOCK, KIND_RATELIMIT, VICTIM_LIMIT_COMMENT,
    run, tool_present, ip_version,
)

TABLE = "flod"
FAMILY = "inet"
SET_SIZE = 65536
SETS = {
    (KIND_BLOCK, 4): "blocklist", (KIND_BLOCK, 6): "blocklist6",
    (KIND_RATELIMIT, 4): "ratelimit", (KIND_RATELIMIT, 6): "ratelimit6",
}
METERS = {4: "rl_meter", 6: "rl_meter6"}
VICTIM_CHAIN = "victim_rules"
RATE_CHAIN = "ratelimit_rules"


def _json(argv):
    res = run(argv)
    if res.returncode != 0:
        return None
    try:
        return json.loads(res.stdout or "{}").get("nftables", [])
    except ValueError:
        return None


class NftBackend(FirewallBackend):
    name = "nftables"
    label = "nftables"

    @classmethod
    def detect(cls):
        if not tool_present("nft"):
            return Detection(cls.name, cls.label, False, "nft is not installed")
        res = run(["nft", "--version"], timeout=5)
        if res.returncode != 0:
            return Detection(cls.name, cls.label, False, "nft did not answer")
        return Detection(cls.name, cls.label, True,
                         "native sets with timeouts in a table of its own")

    # ruleset text

    def _script(self):
        lines = [f"add table {FAMILY} {TABLE}"]
        for (kind, version), name in SETS.items():
            addr = "ipv4_addr" if version == 4 else "ipv6_addr"
            lines.append(f"add set {FAMILY} {TABLE} {name} "
                         f"{{ type {addr}; flags timeout; size {SET_SIZE}; }}")
        for version, name in METERS.items():
            addr = "ipv4_addr" if version == 4 else "ipv6_addr"
            lines.append(f"add set {FAMILY} {TABLE} {name} "
                         f"{{ type {addr}; flags dynamic,timeout; timeout 10s; size {SET_SIZE}; }}")
        lines.append(f"add chain {FAMILY} {TABLE} {RATE_CHAIN}")
        lines.append(f"add chain {FAMILY} {TABLE} {VICTIM_CHAIN}")
        for chain in ("input", "forward"):
            lines.append(f"add chain {FAMILY} {TABLE} {chain} "
                         f"{{ type filter hook {chain} priority -10; policy accept; }}")
            lines.append(f"flush chain {FAMILY} {TABLE} {chain}")
            for version, ip in ((4, "ip"), (6, "ip6")):
                lines.append(f"add rule {FAMILY} {TABLE} {chain} {ip} saddr "
                             f"@{SETS[(KIND_BLOCK, version)]} counter drop")
            lines.append(f"add rule {FAMILY} {TABLE} {chain} jump {RATE_CHAIN}")
            lines.append(f"add rule {FAMILY} {TABLE} {chain} jump {VICTIM_CHAIN}")
        lines.extend(self._rate_rules())
        return "\n".join(lines) + "\n"

    def _rate_rules(self, pps=None):
        pps = self.ratelimit_pps if pps is None else pps
        lines = [f"flush chain {FAMILY} {TABLE} {RATE_CHAIN}"]
        for version, ip in ((4, "ip"), (6, "ip6")):
            lines.append(
                f"add rule {FAMILY} {TABLE} {RATE_CHAIN} {ip} saddr "
                f"@{SETS[(KIND_RATELIMIT, version)]} add @{METERS[version]} "
                f"{{ {ip} saddr limit rate over {int(pps)}/second burst 20 packets }} counter drop")
        return lines

    # backend hooks

    def _setup(self):
        res = run(["nft", "-f", "-"], input_text=self._script())
        if res.returncode != 0:
            self.last_error = (res.stderr or "").strip()
            logging.error(f"[-] nftables setup failed: {self.last_error}")
            return False
        logging.info("[+] nftables table 'inet flod' verified/created.")
        return True

    def _hooks_ok(self):
        items = _json(["nft", "-j", "list", "table", FAMILY, TABLE])
        if not items:
            return False
        hooked = {it["chain"]["name"] for it in items
                  if "chain" in it and it["chain"].get("hook") in ("input", "forward")}
        return {"input", "forward"} <= hooked

    def _add(self, kind, ips, duration):
        groups = {4: [], 6: []}
        for ip in ips:
            version = ip_version(ip)
            if version:
                groups[version].append(ip)
        lines = [f"add element {FAMILY} {TABLE} {SETS[(kind, v)]} "
                 f"{{ {', '.join(f'{ip} timeout {duration}s' for ip in members)} }}"
                 for v, members in groups.items() if members]
        if not lines:
            return False
        res = run(["nft", "-f", "-"], input_text="\n".join(lines) + "\n")
        if res.returncode != 0:
            self.last_error = (res.stderr or "").strip()
            logging.error(f"[-] nftables {kind} failed: {self.last_error}")
        return res.returncode == 0

    def _remove(self, ip):
        version = ip_version(ip)
        if not version:
            return False
        removed = False
        for kind in (KIND_BLOCK, KIND_RATELIMIT):
            res = run(["nft", "delete", "element", FAMILY, TABLE, SETS[(kind, version)],
                       f"{{ {ip} }}"])
            removed = removed or res.returncode == 0
        return removed

    def _set_elements(self, name):
        items = _json(["nft", "-j", "list", "set", FAMILY, TABLE, name]) or []
        for item in items:
            for element in item.get("set", {}).get("elem", []):
                yield element

    def _members(self, kind):
        members = []
        for version in (4, 6):
            for element in self._set_elements(SETS[(kind, version)]):
                if isinstance(element, dict):
                    body = element.get("elem", element)
                    members.append({"ip": str(body.get("val")),
                                    "remaining_seconds": int(body.get("expires", body.get("timeout", 3600)))})
                else:
                    members.append({"ip": str(element), "remaining_seconds": 3600})
        return members

    def _capacity(self):
        found = []
        for kind, name in ((KIND_BLOCK, "ddos_blocklist"), (KIND_RATELIMIT, "ddos_ratelimit")):
            entries = len(self._members(kind))
            found.append((name, entries, SET_SIZE))
        return found

    def _set_ratelimit(self, old_pps, new_pps):
        if old_pps == new_pps:
            return True
        res = run(["nft", "-f", "-"], input_text="\n".join(self._rate_rules(new_pps)) + "\n")
        if res.returncode == 0:
            logging.warning(f"[+] Updated nftables rate cap: {old_pps}/sec -> {new_pps}/sec")
        return res.returncode == 0

    # victim limit

    def _victim_tag(self, victim_ip):
        return f"{VICTIM_LIMIT_COMMENT}-{victim_ip}"

    def _limit_victim(self, victim_ip, pps):
        version = ip_version(victim_ip)
        if not version:
            return False
        ip = "ip" if version == 4 else "ip6"
        rule = (f"add rule {FAMILY} {TABLE} {VICTIM_CHAIN} {ip} daddr {victim_ip} "
                f"limit rate over {int(pps)}/second burst {max(20, int(pps) // 10)} packets "
                f"counter drop comment \"{self._victim_tag(victim_ip)}\"\n")
        return run(["nft", "-f", "-"], input_text=rule).returncode == 0

    def _victim_rules(self, victim_ip):
        items = _json(["nft", "-a", "-j", "list", "chain", FAMILY, TABLE, VICTIM_CHAIN]) or []
        tag = self._victim_tag(victim_ip)
        return [it["rule"] for it in items
                if "rule" in it and it["rule"].get("comment") == tag]

    def _release_victim(self, victim_ip, pps):
        for rule in self._victim_rules(victim_ip):
            run(["nft", "delete", "rule", FAMILY, TABLE, VICTIM_CHAIN, "handle", str(rule["handle"])])
        return True

    def _victim_dropped(self, victim_ip):
        total = 0
        for rule in self._victim_rules(victim_ip):
            for expr in rule.get("expr", []):
                if "counter" in expr:
                    total += int(expr["counter"].get("packets", 0))
        return total

    def _clear_stale_victim_limits(self):
        run(["nft", "flush", "chain", FAMILY, TABLE, VICTIM_CHAIN])

    def _teardown(self):
        run(["nft", "delete", "table", FAMILY, TABLE])

    def _flush(self):
        names = list(SETS.values()) + list(METERS.values())
        results = [run(["nft", "flush", "set", FAMILY, TABLE, name]).returncode == 0 for name in names]
        return all(results)
