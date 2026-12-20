"""Shared types for the VM drivers. Drivers return results and never raise."""
import re
import subprocess
from dataclasses import dataclass
from typing import Any

STATES = (
    "running", "stopped", "paused", "unknown",
    "unsupported", "error", "not_installed", "permission_blocked",
)
ALL_ACTIONS = {"start", "stop", "force_stop", "snapshot", "restore", "list_snapshots", "ip"}
_SNAPSHOT = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_BLOCKED = re.compile(r"authentication failed|permission denied|access denied|polkit|failed to connect socket", re.I)
_MISSING = re.compile(r"failed to get domain|domain not found|could not find|is not registered|cannot find|cannot be found|cannot open vm", re.I)
OUTPUT_CAP = 65536


@dataclass
class VmResult:
    ok: bool
    state: str
    message: str = ""
    data: Any = None


@dataclass
class ToolRun:
    rc: int
    out: str
    err: str
    timed_out: bool = False


def run_tool(argv: list[str], timeout: float = 30.0) -> ToolRun:
    try:
        p = subprocess.run(
            argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL
        )
    except subprocess.TimeoutExpired:
        return ToolRun(124, "", "timed out", True)
    except PermissionError as exc:
        return ToolRun(126, "", str(exc))
    except OSError as exc:
        return ToolRun(127, "", str(exc))
    return ToolRun(
        p.returncode,
        p.stdout[:OUTPUT_CAP].decode("utf-8", "replace"),
        p.stderr[:OUTPUT_CAP].decode("utf-8", "replace"),
    )


def classify_failure(run: ToolRun) -> VmResult:
    text = (run.err or run.out).strip()[:300] or f"exit code {run.rc}"
    if run.rc == 126 or _BLOCKED.search(text):
        return VmResult(False, "permission_blocked", text)
    if _MISSING.search(text):
        return VmResult(False, "error", f"VM not found: {text}")
    return VmResult(False, "error", text)


def valid_vm_name(name: str) -> bool:
    return bool(name) and not name.startswith("-") and "\x00" not in name and "\n" not in name


def valid_snapshot_name(name: str) -> bool:
    return bool(_SNAPSHOT.match(name))


def tool_missing(info) -> VmResult:
    return VmResult(False, info.state, info.detail)
