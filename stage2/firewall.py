"""
firewall.py: finds the firewalls on the host, picks which ones FLOD enforces
through, and fans every enforcement request out to them.

Selection modes (`firewall_config.json`, or the FLOD_FIREWALL variable, which
wins when set):

    auto     one backend, chosen by the rule in choose_auto()
    all      every backend detection found usable
    ask      the operator chooses; the answer is saved. Without a terminal and
             without a saved answer, auto applies and the choice stays pending
             on the dashboard until someone makes it
    a list   explicit backend names, for example "nftables,xdp"

Detection reports what it found and why a backend is unavailable. It never
guesses between several active managers: with more than one it says so and
the mode decides.
"""

import json
import logging
import os
import sys
import threading

import config
from storage import load_json_file, save_json_file
from firewall_base import KIND_BLOCK, KIND_RATELIMIT, KINDS
from firewall_ipset import IpsetBackend, IptablesNftBackend, UfwBackend
from firewall_nft import NftBackend
from firewall_firewalld import FirewalldBackend
from firewall_xdp import XdpBackend

BACKEND_CLASSES = [NftBackend, IptablesNftBackend, IpsetBackend,
                   FirewalldBackend, UfwBackend, XdpBackend]
BY_NAME = {cls.name: cls for cls in BACKEND_CLASSES}
MODES = ("auto", "all", "ask")
DEFAULT_CONFIG = {"mode": "auto", "backends": []}


def detect_all():
    """Detection result for every known backend, in a stable order."""
    found = []
    for cls in BACKEND_CLASSES:
        try:
            found.append(cls.detect())
        except Exception as exc:
            from firewall_base import Detection
            found.append(Detection(cls.name, cls.label, False, f"detection failed: {exc}"))
    return found


def active_managers(detections):
    """Front ends that are running and manage the host firewall."""
    return [d.managed_by for d in detections if d.available and d.managed_by]


def choose_auto(detections):
    """Names for auto mode.

    A running front end (firewalld, ufw) gets its own backend so the rules
    appear where the operator looks. Otherwise native nftables, then the
    iptables flavours. The XDP block map is added whenever the sensor pins it.
    """
    usable = {d.name: d for d in detections if d.available}
    for name in ("firewalld", "ufw", "nftables", "iptables-nft", "ipset"):
        if name in usable:
            chosen = [name]
            break
    else:
        chosen = []
    if "xdp" in usable and chosen:
        chosen.append("xdp")
    return chosen


def resolve_names(mode, backends, detections):
    """Backend names to run, and a note when the request could not be met."""
    usable = {d.name for d in detections if d.available}
    if mode == "all":
        return [d.name for d in detections if d.available], ""
    if mode == "list":
        picked = [n for n in backends if n in usable]
        missing = [n for n in backends if n not in usable]
        note = f"unavailable: {', '.join(missing)}" if missing else ""
        return picked, note
    return choose_auto(detections), ""


def _env_request():
    raw = os.environ.get("FLOD_FIREWALL", "").strip().lower()
    if not raw:
        return None
    if raw in MODES:
        return {"mode": raw, "backends": []}
    return {"mode": "list", "backends": [p.strip() for p in raw.split(",") if p.strip()]}


def load_choice():
    env = _env_request()
    if env:
        return env, "environment"
    saved = load_json_file(config.FIREWALL_CONFIG_PATH, DEFAULT_CONFIG)
    mode = saved.get("mode", "auto")
    backends = [b for b in saved.get("backends", []) if b in BY_NAME]
    if mode == "list" or (mode == "ask" and backends):
        return {"mode": "list", "backends": backends}, "saved"
    return {"mode": mode if mode in MODES else "auto", "backends": []}, "saved"


def save_choice(mode, backends):
    if mode not in MODES and mode != "list":
        raise ValueError("unknown firewall mode")
    names = [b for b in backends if b in BY_NAME]
    save_json_file(config.FIREWALL_CONFIG_PATH,
                   {"mode": mode if mode != "list" else "list", "backends": names})


def prompt_operator(detections, ask=input, out=print):
    """Interactive choice. Returns (mode, backends)."""
    usable = [d for d in detections if d.available]
    out("Firewalls found on this host:")
    for i, d in enumerate(detections, 1):
        state_text = "usable" if d.available else "not usable"
        out(f"  {i}. {d.label} ({d.name}): {state_text}, {d.reason}")
    out("")
    out("Enter a number or a comma separated list, 'all' for every usable one,")
    out("or press Enter for auto (" + (", ".join(choose_auto(detections)) or "none") + ").")
    while True:
        answer = ask("Use which? ").strip().lower()
        if answer == "":
            return "auto", []
        if answer == "all":
            return "all", []
        try:
            picks = [detections[int(p) - 1].name for p in answer.split(",")]
        except (ValueError, IndexError):
            out("Not a valid choice, try again.")
            continue
        bad = [p for p in picks if p not in {d.name for d in usable}]
        if bad:
            out(f"Not usable on this host: {', '.join(bad)}")
            continue
        return "list", picks


class FirewallManager:
    def __init__(self):
        self._backends = []
        self.configured = False
        self.mode = "auto"
        self.source = "default"
        self.pending_choice = False
        self.note = ""
        self.detections = []
        self._warned = set()
        self._request = ("auto", [])
        self._lock = threading.RLock()

    # configuration

    def configure(self, interactive=None, detections=None):
        """Detect, choose and set up. Safe to call again to switch backends."""
        with self._lock:
            self.detections = detections if detections is not None else detect_all()
            request, self.source = load_choice()
            mode, backends = request["mode"], request["backends"]
            self.pending_choice = False
            if mode == "ask":
                tty = sys.stdin is not None and sys.stdin.isatty() if interactive is None else interactive
                if tty:
                    mode, backends = prompt_operator(self.detections)
                    save_choice(mode, backends)
                    self.source = "operator"
                else:
                    self.pending_choice = True
                    logging.warning("[Firewall] Mode is 'ask' with no saved choice and no terminal: "
                                    "using auto until the operator chooses on the dashboard.")
                    mode = "auto"
            self.mode = "ask" if self.pending_choice else mode
            names, self.note = resolve_names(mode, backends, self.detections)
            self._request = (mode, list(backends))
            if len(active_managers(self.detections)) > 1 and mode == "auto":
                logging.warning("[Firewall] More than one firewall manager is active "
                                f"({', '.join(active_managers(self.detections))}); auto picked "
                                f"{names or 'nothing'}. Set a choice to override.")
            return self._activate(names)

    def _activate(self, names):
        wanted = [BY_NAME[n] for n in names]
        keep = {type(b).__name__: b for b in self._backends}
        new = []
        for cls in wanted:
            new.append(keep.pop(cls.__name__, None) or cls())
        for old in keep.values():
            old.teardown()
        self._sweep_unselected_victim_rules(names)
        pps = config.get_enforcement_config()["ratelimit_hashlimit_pps"]
        ready = []
        for backend in new:
            if backend.setup(pps):
                ready.append(backend)
                logging.info(f"[Firewall] Enforcing through {backend.label}.")
            else:
                logging.error(f"[Firewall] {backend.label} could not be set up: {backend.last_error}")
        self._backends = ready
        self.configured = True
        if not ready:
            logging.error("[Firewall] No enforcement backend is active: blocks and rate caps will not be applied.")
        return [b.name for b in ready]

    def _sweep_unselected_victim_rules(self, names):
        """Remove victim limit rules a crashed run left in a backend that is no
        longer selected, since nothing would ever release them. The nftables
        table is shared with firewalld, so it is swept only when neither is
        selected."""
        sweep = [IpsetBackend, IptablesNftBackend, UfwBackend]
        if "nftables" not in names and "firewalld" not in names:
            sweep.append(NftBackend)
        for cls in sweep:
            if cls.name in names:
                continue
            try:
                if cls.detect().available:
                    cls()._clear_stale_victim_limits()
            except Exception as exc:
                logging.warning(f"[Firewall] Could not sweep stale victim rules of {cls.name}: {exc}")

    def use(self, names):
        """Set up exactly these backends for this process only. Nothing is
        saved. For tools and validation that exercise one backend at a time."""
        unknown = [n for n in names if n not in BY_NAME]
        if unknown:
            raise ValueError(f"unknown backend: {unknown[0]}")
        with self._lock:
            self._request = ("list", list(names))
            return self._activate(list(names))

    def adopt(self):
        """Instantiate the backends the saved choice would use, without
        setting anything up. For tools that inspect or empty enforcement state
        while Stage 2 is stopped."""
        with self._lock:
            self.detections = detect_all()
            request, self.source = load_choice()
            mode = "auto" if request["mode"] == "ask" else request["mode"]
            names, self.note = resolve_names(mode, request["backends"], self.detections)
            self._backends = [BY_NAME[n]() for n in names]
            self.configured = True
            return names

    def flush(self):
        """Empty every active backend's block and rate cap entries."""
        return all([b.flush() for b in self.active()])

    def count(self, kind):
        return len(self.members(kind))

    def select(self, mode, backends=()):
        save_choice(mode, list(backends))
        self.source = "operator"
        return self.configure(interactive=False)

    def active(self):
        """Backends in use. Before configure() the proven ipset path applies,
        so code that never runs detection keeps its old behaviour."""
        with self._lock:
            if not self.configured and not self._backends:
                return [IpsetBackend()]
            return list(self._backends)

    # fan out

    def _supporting(self, need):
        return [b for b in self.active() if need in b.supports]

    def _warn_once(self, key, text):
        if key not in self._warned:
            self._warned.add(key)
            logging.warning(text)

    def add(self, kind, ips, duration):
        targets = self._supporting(kind)
        if not targets:
            self._warn_once(kind, f"[Firewall] No active backend can {kind}.")
            return False
        results = [b.add(kind, ips, duration) for b in targets]
        return any(results)

    def add_bulk(self, kind, ips, duration):
        results = []
        for b in self._supporting(kind):
            if hasattr(b, "add_many"):
                results.append(b.add_many(kind, ips, duration))
            else:
                results.append(b.add(kind, ips, duration))
        return any(results)

    def remove(self, ip):
        return any([b.remove(ip) for b in self.active()])

    def members(self, kind):
        seen, merged = set(), []
        for b in self._supporting(kind):
            for member in b.members(kind):
                if member["ip"] not in seen:
                    seen.add(member["ip"])
                    merged.append(member)
        return merged

    def capacity(self):
        return [item for b in self.active() for item in b.capacity()]

    def set_ratelimit(self, old_pps, new_pps):
        for b in self._supporting(KIND_RATELIMIT):
            b.set_ratelimit(old_pps, new_pps)

    def limit_victim(self, victim_ip, pps):
        results = [b.limit_victim(victim_ip, pps) for b in self._supporting("victim")]
        return any(results)

    def release_victim(self, victim_ip, pps):
        for b in self._supporting("victim"):
            b.release_victim(victim_ip, pps)

    def victim_dropped(self, victim_ip):
        return sum(b.victim_dropped(victim_ip) for b in self._supporting("victim"))

    def _join_late_extras(self):
        """Add an extra backend (the XDP block map) that became usable after
        startup, for example because the sensor loaded its program after Stage 2
        came up. Only when the choice in force would have included it."""
        mode, backends = self._request
        if not self.configured or not (mode in ("auto", "all") or "xdp" in backends):
            return []
        joined = []
        have = {b.name for b in self._backends}
        for cls in BACKEND_CLASSES:
            if cls.name in have or cls.name not in ("xdp",) or not self._backends:
                continue
            detection = cls.detect()
            if not detection.available:
                continue
            backend = cls()
            if backend.setup(config.get_enforcement_config()["ratelimit_hashlimit_pps"]):
                with self._lock:
                    self._backends.append(backend)
                joined.append(cls.name)
                logging.info(f"[Firewall] {backend.label} became available, now enforcing through it too.")
        return joined

    def reconcile(self):
        restored = [b.name for b in self.active() if b.reconcile()]
        self._join_late_extras()
        return restored

    # report

    def report(self):
        return {
            "mode": self.mode,
            "source": self.source,
            "pending_choice": self.pending_choice,
            "note": self.note,
            "managers": active_managers(self.detections),
            "detected": [d.as_dict() for d in self.detections],
            "active": [b.status() for b in self._backends],
        }


manager = FirewallManager()
