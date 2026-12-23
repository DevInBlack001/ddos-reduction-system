"""Tool detection, lab.conf validation and writing, and host reachability checks."""
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from labctl.config import MAX_CONF_BYTES, LabConfError, VmSpec, key_allowed, parse_lab_conf, vm_specs
from labctl.vms.base import classify_failure, run_tool
from labctl.vms.detect import find_tool

_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_LINE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=")
_UNSAFE = re.compile(r'[\x00\r\n"`\\]|\$(?!HOME(?![A-Za-z0-9_]))')
_HOST = re.compile(r"^[A-Za-z0-9_.@:%\[\]-]+$")
MAX_VALUE = 4096

TOOLS = [
    ("virsh", "LABCTL_VIRSH"),
    ("VBoxManage", "LABCTL_VBOXMANAGE"),
    ("vmrun", "LABCTL_VMRUN"),
    ("qemu-system-x86_64", "LABCTL_QEMU"),
    ("ssh", "LABCTL_SSH"),
    ("rsync", "LABCTL_RSYNC"),
]


class ConfError(Exception):
    def __init__(self, key: str, message: str):
        super().__init__(f"{key}: {message}" if key else message)
        self.key = key
        self.message = message


@dataclass
class ToolReport:
    name: str
    state: str
    path: str | None
    detail: str


@dataclass
class HostCheck:
    ok: bool
    state: str
    message: str


def tool_report() -> list[ToolReport]:
    reports = []
    for name, env_var in TOOLS:
        info = find_tool(name, env_var, [f"/usr/bin/{name}", f"/usr/local/bin/{name}"])
        reports.append(ToolReport(name, info.state, info.path, info.detail))
    return reports


def _value_problem(value: str) -> str | None:
    if len(value) > MAX_VALUE:
        return "value is too long"
    if _UNSAFE.search(value):
        return 'value may not contain quotes, backticks, backslashes, newlines or "$" (except $HOME)'
    return None


def validate_conf(values: dict[str, str]) -> list[ConfError]:
    errors = []
    for key, value in values.items():
        if not _KEY.match(key):
            errors.append(ConfError(key, "key must be letters, digits and underscores"))
        elif not key_allowed(key):
            errors.append(ConfError(key, "this setting is not accepted in lab.conf"))
        elif (problem := _value_problem(str(value))):
            errors.append(ConfError(key, problem))
    for spec in vm_specs({k: str(v) for k, v in values.items()}):
        if spec.error:
            errors.append(ConfError(f"VM_{spec.name}_DRIVER", spec.error))
    return errors


def write_conf(path: Path, values: dict[str, str]) -> None:
    if path.is_symlink():
        raise ConfError("", f"{path} is a symlink and was not written")
    exists = path.exists()
    try:
        current = parse_lab_conf(path) if exists else {}
    except LabConfError as exc:
        raise ConfError("", str(exc)) from exc
    for key, value in values.items():
        if not _KEY.match(key):
            raise ConfError(key, "key must be letters, digits and underscores")
        if not key_allowed(key):
            raise ConfError(key, "this setting is not accepted in lab.conf")
        if current.get(key) != value and (problem := _value_problem(value)):
            raise ConfError(key, problem)

    lines, seen = [], set()
    if exists:
        with open(path, "rb") as fh:
            text = fh.read(MAX_CONF_BYTES).decode("utf-8", "replace")
        for line in text.splitlines():
            m = _LINE.match(line)
            if not m or line.lstrip().startswith("#"):
                lines.append(line)
                continue
            key = m.group(1)
            if key not in values or key in seen:
                continue
            seen.add(key)
            lines.append(line if current.get(key) == values[key] else f'{key}="{values[key]}"')
    lines += [f'{k}="{v}"' for k, v in values.items() if k not in seen]

    mode = (path.stat().st_mode & 0o777) if exists else 0o600
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write("\n".join(lines) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def check_host(spec: VmSpec) -> HostCheck:
    if not spec.host:
        return HostCheck(False, "error", "no host is configured for this VM")
    if spec.host.startswith("-") or not _HOST.match(spec.host) or spec.key.startswith("-"):
        return HostCheck(False, "error", "the host or key value is not valid")
    info = find_tool("ssh", "LABCTL_SSH", ["/usr/bin/ssh", "/usr/local/bin/ssh"])
    if info.state != "found":
        return HostCheck(False, info.state, info.detail)
    argv = [info.path, "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
    if spec.key:
        argv += ["-i", spec.key]
    run = run_tool(argv + ["--", spec.host, "true"], timeout=15)
    if run.rc == 0:
        return HostCheck(True, "running", "reachable")
    failed = classify_failure(run)
    return HostCheck(False, failed.state, failed.message)
