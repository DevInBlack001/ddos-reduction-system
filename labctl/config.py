"""Reads lab/lab.conf as data. The file is never sourced or executed."""
import os
import re
from dataclasses import dataclass
from pathlib import Path

DRIVERS = ("libvirt", "virtualbox", "vmware", "qemu")
_LINE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$')
MAX_CONF_BYTES = 256 * 1024


FIXED_KEYS = frozenset({
    "VMS", "GW_INGRESS_IFACE", "GW_EGRESS_IFACE", "VICTIM_IP", "VICTIM_PORT", "VICTIM2_ADDRS", "VICTIM2_PORT", "CAPTURE_MODE",
    "STAGE1_TUNING", "REMOTE_TRAIN_CSV",
})
_KEY_PATTERNS = (
    re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*_(HOST|KEY)$"),
    re.compile(r"^VM_[A-Za-z0-9]+_(DRIVER|NAME|QEMU_CMD|QEMU_PIDFILE|QEMU_QMP)$"),
)


class LabConfError(ValueError):
    pass


def key_allowed(key: str) -> bool:
    return key in FIXED_KEYS or any(p.match(key) for p in _KEY_PATTERNS)


@dataclass
class QemuSpec:
    cmd: str
    pidfile: str
    qmp: str


@dataclass
class VmSpec:
    name: str
    driver: str
    vm_name: str
    host: str
    key: str
    qemu: QemuSpec | None = None
    error: str | None = None


def _unquote(raw: str) -> str:
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw.split("#", 1)[0].strip()


def parse_lab_conf(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    with open(path, "rb") as fh:
        text = fh.read(MAX_CONF_BYTES).decode("utf-8", "replace")
    home = os.environ.get("HOME", "")
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _LINE.match(line)
        if m:
            if not key_allowed(m.group(1)):
                raise LabConfError(f"{m.group(1)} is not a setting lab.conf accepts")
            values[m.group(1)] = _unquote(m.group(2)).replace("$HOME", home)
    return values


def vm_specs(values: dict[str, str]) -> list[VmSpec]:
    specs = []
    for name in values.get("VMS", "").split():
        driver = values.get(f"VM_{name}_DRIVER", "")
        spec = VmSpec(
            name=name,
            driver=driver,
            vm_name=values.get(f"VM_{name}_NAME", name),
            host=values.get(f"{name.upper()}_HOST", ""),
            key=values.get(f"{name.upper()}_KEY", ""),
        )
        if spec.host.startswith("-") or spec.key.startswith("-"):
            spec.error = "the host or key value may not start with a dash"
        elif driver not in DRIVERS:
            spec.error = f"unknown driver '{driver}' (expected one of {', '.join(DRIVERS)})"
        elif driver == "qemu":
            cmd = values.get(f"VM_{name}_QEMU_CMD", "")
            pid = values.get(f"VM_{name}_QEMU_PIDFILE", "")
            qmp = values.get(f"VM_{name}_QEMU_QMP", "")
            if cmd and pid and qmp:
                spec.qemu = QemuSpec(cmd, pid, qmp)
            else:
                spec.error = "qemu needs QEMU_CMD, QEMU_PIDFILE and QEMU_QMP"
        specs.append(spec)
    return specs
