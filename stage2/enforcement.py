"""
enforcement.py: block, rate limit and unblock actions, which it hands to the
firewall backends in firewall.py, and victim-IP resolution.
"""

import os
import json
import ipaddress
import time
import subprocess
import logging

import config
import state
import db
import firewall
from firewall_base import KIND_BLOCK, KIND_RATELIMIT
from storage import load_json_file

# What gets written to logs.classification by an enforcement action.
# The two rate-limit labels record why the cap was applied, which the cap
# itself does not distinguish: the same ipset holds sources of an
# unattributable DDoS and the dominant source of a legitimate flash crowd.
CLASS_BLOCKED = "Blocked"
CLASS_RATELIMITED = "Rate Limited"
CLASS_RATELIMITED_FLASH = "Rate Limited (Flash Crowd)"
CLASS_RELEASED = "Released"

# Only a block names an address as an attacker. Blocking requires a DDoS
# verdict sustained across block_hysteresis_windows and a source the window
# actually attributes the traffic to. Rate-limiting requires neither: the
# aggregate fallback caps every active flow to the victim when no individual
# source is attributable, so its members are whoever was talking to the host
# at the time, not confirmed attackers.
DDOS_CLASSIFICATIONS = (CLASS_BLOCKED,)


def record_ddos_source(ip, classification, victim_ip, src_rate, when):
    """Note an address named as an attacker by a block.

    Any lesser action clears an earlier entry instead of adding one: the most
    recent verdict for an address is the one that stands.
    """
    if classification not in DDOS_CLASSIFICATIONS:
        state.ddos_sources.pop(ip, None)
        return

    state.ddos_sources[ip] = {
        "ip": ip,
        "victim_ip": victim_ip,
        "rate": src_rate,
        "timestamp": when,
        "action": classification,
    }
    _prune_ddos_sources()


def _prune_ddos_sources():
    """Keep the newest entries once the cap is passed.

    How many sources appear is attacker controlled, so the bound is on count
    rather than on age. Trimmed well below the cap rather than to it, so a
    flood does not pay for a sort on every source it adds.
    """
    if len(state.ddos_sources) <= state.DDOS_SOURCES_MAX:
        return
    keep = int(state.DDOS_SOURCES_MAX * 0.9)
    newest = sorted(
        state.ddos_sources.items(),
        key=lambda item: item[1]["timestamp"],
        reverse=True,
    )[:keep]
    state.ddos_sources.clear()
    state.ddos_sources.update(newest)


def load_ddos_sources():
    """Rebuild the DDoS source list from the incident log at startup.

    ipset entries outlive the Stage 2 process, so without this a restart
    during an attack leaves enforcement active but the dashboard unable to
    say which addresses it is enforcing against.
    """
    try:
        conn = db.connect()
        rows = conn.execute(
            "SELECT src_ip, dst_ip, rate, timestamp, classification FROM logs"
            " WHERE classification IN (?, ?, ?)"
            " ORDER BY id DESC LIMIT ?",
            (CLASS_BLOCKED, CLASS_RATELIMITED, CLASS_RATELIMITED_FLASH,
             state.DDOS_SOURCES_MAX * 4),
        ).fetchall()
        conn.close()
    except Exception as e:
        logging.error(f"[-] Could not restore the DDoS source list: {e}")
        return

    seen = set()
    for src_ip, dst_ip, rate, when, classification in rows:
        # Rows arrive newest first, so a later row for the same address is
        # an older action and must not overwrite the current verdict.
        if src_ip in seen:
            continue
        seen.add(src_ip)
        record_ddos_source(src_ip, classification, dst_ip, rate, when)

    if state.ddos_sources:
        logging.info(f"[+] Restored {len(state.ddos_sources)} DDoS source records from the incident log")


def resolve_victim_ip(victim_ip=None):
    if victim_ip and victim_ip not in ("Unknown", "0.0.0.0", "::"):
        return victim_ip

    try:
        if os.path.exists(config.VICTIMS_PATH):
            with open(config.VICTIMS_PATH, "r") as f:
                victims = json.load(f)
                active_victims = [v["ip"] for v in victims if v.get("active")]
                if active_victims:
                    return active_victims[0]
                if victims:
                    return victims[0]["ip"]
    except Exception:
        pass

    if state.last_metrics_by_target:
        return next(iter(state.last_metrics_by_target.keys()))

    return "Unknown"


# Kernel netfilter blocklist control (ipset / iptables)

def update_ratelimit_hashlimit(old_pps, new_pps):
    """Called when the operator changes ratelimit_hashlimit_pps on the
    dashboard. Every active backend replaces its cap rule."""
    if old_pps == new_pps:
        return
    firewall.manager.set_ratelimit(old_pps, new_pps)


def setup_firewall():
    """Detect the firewalls on the host, choose the enforcement backends and
    set them up. The cap comes from the saved enforcement config so a value
    saved before a restart takes effect immediately."""
    try:
        return firewall.manager.configure()
    except Exception as e:
        logging.warning(f"[-] Could not set up the firewall backends: {e}")
        return []


def setup_ipset():
    """Name kept for callers that predate the backend choice."""
    if firewall.manager.configured:
        return [b.name for b in firewall.manager.active()]
    return setup_firewall()


_LOCAL_ADDR_TTL = 60.0
_local_addr_cache = (0.0, frozenset())


_whitelist_last_good = []
_whitelist_failure_logged = False


def load_whitelist():
    """The whitelist, or the last good copy when the file cannot be parsed.

    A broken file must not turn into an empty whitelist, which would let
    enforcement act against addresses the operator protected.
    """
    global _whitelist_last_good, _whitelist_failure_logged
    path = config.WHITELIST_PATH
    if not os.path.lexists(path):
        _whitelist_last_good = list(load_json_file(path, []))
        return list(_whitelist_last_good)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "r") as handle:
            data = json.load(handle)
        if not isinstance(data, list):
            raise ValueError("whitelist is not a JSON list")
    except Exception as e:
        if not _whitelist_failure_logged:
            logging.error(f"[-] Whitelist file {path} is unreadable ({e}); keeping the last good list "
                          f"of {len(_whitelist_last_good)} entries.")
            _whitelist_failure_logged = True
        return list(_whitelist_last_good)
    _whitelist_failure_logged = False
    _whitelist_last_good = data
    return list(data)


def _local_addresses():
    """Addresses configured on this machine, cached for a minute."""
    global _local_addr_cache
    stamp, cached = _local_addr_cache
    if time.time() - stamp < _LOCAL_ADDR_TTL:
        return cached
    found = set()
    try:
        last = None
        with open("/proc/net/fib_trie") as handle:
            for line in handle:
                text = line.strip()
                if text.startswith("|--"):
                    last = text[3:].strip()
                elif text.startswith("/32") and text.endswith("host LOCAL") and last:
                    found.add(last)
    except OSError:
        pass
    try:
        with open("/proc/net/if_inet6") as handle:
            for line in handle:
                raw = line.split()[0]
                found.add(str(ipaddress.IPv6Address(int(raw, 16))))
    except (OSError, ValueError, IndexError):
        pass
    _local_addr_cache = (time.time(), frozenset(found))
    return _local_addr_cache[1]


def _in_networks(addr, entries):
    """True when addr equals or falls inside any entry (address or CIDR)."""
    for entry in entries:
        try:
            if addr in ipaddress.ip_network(str(entry).strip(), strict=False):
                return True
        except ValueError:
            continue
    return False


def _enforce_context():
    """Local addresses, protected host entries and the whitelist, read once."""
    victims = load_json_file(config.VICTIMS_PATH, [])
    return (_local_addresses(),
            [v.get("ip", "") for v in victims if isinstance(v, dict)],
            load_whitelist())


def never_enforce_reason(ip, context=None):
    """Why this address must not be blocked or rate limited, or None.

    A forged source address could otherwise turn enforcement against the
    protected hosts, this gateway or the operator. A caller checking many
    addresses passes one `context` from `_enforce_context()`.
    """
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return "not a valid address"
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return "loopback, unspecified, multicast or link local"
    local, victims, whitelist = context if context is not None else _enforce_context()
    if str(addr) in local:
        return "an address of this gateway"
    if _in_networks(addr, victims):
        return "a protected host"
    if _in_networks(addr, whitelist):
        return "whitelisted"
    return None


def block_ip(ip, duration=3600, victim_ip="Unknown", src_rate=None, entropy=None):
    """Add offending IP to ddos_blocklist."""
    now = time.time()

    if ip in state.recently_blocked and now - state.recently_blocked[ip] < 10.0:
        return

    victim_ip = resolve_victim_ip(victim_ip)
    try:
        reason = never_enforce_reason(ip)
        if reason:
            logging.warning(f"[Enforcement] Skipping block for {ip}: {reason}.")
            return

        # NAT-safe enforcement: a shared egress IP fronts many hosts, so the
        # unconditional DROP in ddos_blocklist would cut off every legitimate
        # user behind it. Throttle instead, the attacker's share of the
        # traffic is capped while everyone else keeps working.
        shared_ips = load_json_file(config.SHARED_IPS_PATH, [])
        if ip in shared_ips:
            logging.warning(
                f"[NAT-Safe] {ip} is marked as a shared/NAT egress point, "
                f"rate-limiting instead of hard-blocking."
            )
            ratelimit_ip(ip, duration=duration, victim_ip=victim_ip, src_rate=src_rate,
                         entropy=entropy)
            return

        if firewall.manager.add(KIND_BLOCK, [ip], duration):
            logging.warning(f"[!!!] MITIGATION TRIGGERED: Blocked offending IP {ip} (duration: {duration}s)")
            db.log_incident(now, ip, CLASS_BLOCKED, victim_ip, src_rate, entropy)
            record_ddos_source(ip, CLASS_BLOCKED, victim_ip, src_rate, now)
        else:
            logging.error(f"[-] Failed to block IP {ip}")
    except Exception as e:
        logging.error(f"[-] Error enforcing a block: {e}")
    finally:
        state.recently_blocked[ip] = now

def ratelimit_ip(ip, duration=3600, victim_ip="Unknown", src_rate=None,
                 classification=CLASS_RATELIMITED, entropy=None):
    """Add offending IP to ddos_ratelimit set (enforces the configured
    ratelimit_hashlimit_pps cap, default 50pps).

    `classification` is what gets recorded, and it is not always the same
    verdict. The same cap is applied both to sources of a DDoS the classifier
    could not attribute to any single address, and, precautionarily, to the
    dominant source of a window judged a legitimate flash crowd. Recording
    both as the same thing makes the two indistinguishable afterwards, so the
    flash crowd path passes CLASS_RATELIMITED_FLASH instead."""
    now = time.time()

    if ip in state.recently_blocked and now - state.recently_blocked[ip] < 10.0:
        return

    victim_ip = resolve_victim_ip(victim_ip)
    try:
        reason = never_enforce_reason(ip)
        if reason:
            logging.warning(f"[Enforcement] Skipping rate-limit for {ip}: {reason}.")
            return

        if firewall.manager.add(KIND_RATELIMIT, [ip], duration):
            rl_cap = config.get_enforcement_config()["ratelimit_hashlimit_pps"]
            logging.warning(f"[!!!] MITIGATION TRIGGERED: Rate-limited offending IP {ip} (duration: {duration}s, {rl_cap}pps cap)")
            db.log_incident(now, ip, classification, victim_ip, src_rate, entropy)
            record_ddos_source(ip, classification, victim_ip, src_rate, now)
        else:
            logging.error(f"[-] Failed to rate-limit IP {ip}")
    except Exception as e:
        logging.error(f"[-] Error enforcing a rate limit: {e}")
    finally:
        state.recently_blocked[ip] = now

def ratelimit_ips(entries, duration=3600, victim_ip="Unknown",
                  classification=CLASS_RATELIMITED, entropy=None):
    """Rate limit many addresses with one ipset call and one database write.

    `entries` is a list of (ip, src_rate). Doing this per address cost seconds
    per window under a randomized source flood: an ipset process, two file
    reads and a database commit for every source. Returns the number of
    addresses added.
    """
    now = time.time()
    victim_ip = resolve_victim_ip(victim_ip)
    context = _enforce_context()
    accepted = []
    skipped = 0
    for ip, src_rate in entries:
        recent = state.recently_blocked.get(ip)
        if recent is not None and now - recent < 10.0:
            continue
        if never_enforce_reason(ip, context):
            skipped += 1
            continue
        accepted.append((str(ip).strip(), src_rate))
    if not accepted:
        return 0

    try:
        ok = firewall.manager.add_bulk(KIND_RATELIMIT, [ip for ip, _ in accepted], int(duration))
    except Exception as e:
        logging.error(f"[-] Error enforcing a rate limit: {e}")
        return 0
    if not ok:
        logging.error(f"[-] Failed to rate-limit {len(accepted)} addresses")
        return 0

    rl_cap = config.get_enforcement_config()["ratelimit_hashlimit_pps"]
    logging.warning(
        f"[!!!] MITIGATION TRIGGERED: Rate-limited {len(accepted)} offending IPs "
        f"(duration: {duration}s, {rl_cap}pps cap), {skipped} never-enforce addresses skipped."
    )
    db.log_incidents([(now, ip, victim_ip, rate, entropy, classification) for ip, rate in accepted])
    for ip, rate in accepted:
        record_ddos_source(ip, classification, victim_ip, rate, now)
        state.recently_blocked[ip] = now
    return len(accepted)


def unblock_ip(ip, victim_ip="Unknown"):
    """Remove IP from both ddos_blocklist and ddos_ratelimit."""
    victim_ip = resolve_victim_ip(victim_ip)
    try:
        if firewall.manager.remove(ip):
            logging.info(f"[+] Released firewall block/rate-limit for IP {ip}")
            db.log_incident(time.time(), ip, CLASS_RELEASED, victim_ip)
            return True
        logging.error(f"[-] Failed to release IP {ip}")
        return False
    except Exception as e:
        logging.error(f"[-] Error releasing {ip}: {e}")
        return False


def check_ipset_capacity():
    """Log an alert when an enforcement set passes config.IPSET_WARN_FRACTION
    of its capacity, for every active backend."""
    for name, entries, maxelem in firewall.manager.capacity():
        if maxelem <= 0:
            continue
        usage = entries / maxelem
        if usage > config.IPSET_WARN_FRACTION:
            logging.critical(
                f"[!!!] CAPACITY ALERT: {name} is at {usage:.1%} capacity "
                f"({entries}/{maxelem} entries). New attackers may fail to be enforced."
            )
        else:
            logging.info(f"[+] {name} capacity: {entries}/{maxelem} entries ({usage:.1%})")


def run_ipset_monitor():
    """Background thread: every 30 seconds, re-check that each backend's hook
    is still in place (a firewall reload removes it) and watch capacity."""
    logging.info("[+] Starting firewall monitor thread...")
    while True:
        try:
            restored = firewall.manager.reconcile()
            if restored:
                logging.warning(f"[Firewall] Restored enforcement after a reload: {', '.join(restored)}")
            check_ipset_capacity()
        except Exception as e:
            logging.error(f"[-] Firewall monitor error: {e}")
        time.sleep(30)


def get_blocked_ips():
    """Blocked IPs and remaining seconds, read from the active backends."""
    return firewall.manager.members(KIND_BLOCK)


def get_ratelimited_ips():
    """Throttled IPs and remaining seconds. The cap is operator-configurable
    (ratelimit_hashlimit_pps)."""
    return firewall.manager.members(KIND_RATELIMIT)


# Victim level limit, for floods no single source carries.

_VICTIM_LIMIT_COMMENT = "flod-victim-limit"
# victim ip -> (pps, expiry epoch seconds)
_victim_limits = {}


def victim_limit_pps(cfg, calm_rate):
    """Aggregate cap for a victim: the multiplier times its calm rate, never
    below the floor. With no calm rate yet the floor applies."""
    cap = cfg["victim_limit_floor_pps"]
    if calm_rate is not None:
        cap = max(cap, cfg["victim_limit_multiplier"] * calm_rate)
    return int(cap)


def limit_victim(victim_ip, pps, duration, now=None):
    """Cap packets per second toward one victim for `duration` seconds.
    Renewing an active limit moves its expiry and keeps its cap."""
    now = time.time() if now is None else now
    try:
        ipaddress.ip_address(victim_ip)
    except ValueError:
        return False
    active = _victim_limits.get(victim_ip)
    if active is not None:
        _victim_limits[victim_ip] = (active[0], now + duration)
        return True
    if not firewall.manager.limit_victim(victim_ip, pps):
        firewall.manager.release_victim(victim_ip, pps)
        logging.error(f"[!] Could not install the victim limit for {victim_ip}.")
        return False
    _victim_limits[victim_ip] = (pps, now + duration)
    logging.warning(f"[+] Victim limit on {victim_ip}: {pps} pps for {duration}s.")
    return True


def victim_limit_dropped(victim_ip):
    """Packets the victim's limit rules have dropped so far."""
    return firewall.manager.victim_dropped(victim_ip)


def release_victim_limit(victim_ip):
    active = _victim_limits.pop(victim_ip, None)
    if active is None:
        return
    dropped = victim_limit_dropped(victim_ip)
    firewall.manager.release_victim(victim_ip, active[0])
    logging.info(f"[+] Victim limit on {victim_ip} released after dropping {dropped} packets.")


def release_expired_victim_limits(now=None):
    now = time.time() if now is None else now
    for victim_ip, (_, expiry) in list(_victim_limits.items()):
        if expiry <= now:
            release_victim_limit(victim_ip)


def active_victim_limits():
    return {ip: {"pps": pps, "remaining_seconds": max(0, int(exp - time.time()))}
            for ip, (pps, exp) in _victim_limits.items()}


