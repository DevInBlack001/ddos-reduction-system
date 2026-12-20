import os
import re

from labctl.config import VmSpec
from labctl.vms.base import (
    ALL_ACTIONS, VmResult, classify_failure, run_tool, tool_missing,
    valid_snapshot_name, valid_vm_name,
)
from labctl.vms.detect import find_tool

HOST_TYPES = ("ws", "fusion", "player")
_IP = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*$", re.M)
_INVALID_SNAP = VmResult(False, "error", "snapshot names use letters, digits, dot, dash, underscore")


class VmwareDriver:
    """vm_name holds the path of the .vmx file."""

    def __init__(self, spec: VmSpec):
        self.spec = spec

    def capabilities(self) -> set[str]:
        return set(ALL_ACTIONS)

    def _vmrun(self, *args: str):
        host_type = os.environ.get("LABCTL_VMWARE_TYPE", "ws")
        if host_type not in HOST_TYPES:
            return VmResult(False, "error", f"LABCTL_VMWARE_TYPE must be one of {', '.join(HOST_TYPES)}"), None
        info = find_tool("vmrun", "LABCTL_VMRUN", [
            "/usr/bin/vmrun", "/usr/local/bin/vmrun",
            "/Applications/VMware Fusion.app/Contents/Library/vmrun",
        ])
        if info.state != "found":
            return tool_missing(info), None
        return None, run_tool([info.path, "-T", host_type, *args])

    def _checked(self) -> VmResult | None:
        path = self.spec.vm_name
        if not valid_vm_name(path) or not path.endswith(".vmx"):
            return VmResult(False, "error", "the VM name must be the path of a .vmx file")
        return None

    def status(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._vmrun("list")
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        running = self.spec.vm_name in run.out.splitlines()
        return VmResult(True, "running" if running else "stopped", "")

    def _act(self, *args: str) -> VmResult:
        missing, run = self._vmrun(*args)
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        state = self.status()
        return VmResult(True, state.state if state.ok else "unknown", "")

    def start(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        current = self.status()
        if current.state == "running":
            return VmResult(True, "running", "already running")
        if not current.ok:
            return current
        return self._act("start", self.spec.vm_name, "nogui")

    def stop(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        current = self.status()
        if current.state == "stopped":
            return VmResult(True, "stopped", "already stopped")
        if not current.ok:
            return current
        return self._act("stop", self.spec.vm_name, "soft")

    def force_stop(self) -> VmResult:
        return self._checked() or self._act("stop", self.spec.vm_name, "hard")

    def snapshot(self, name: str) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        if not valid_snapshot_name(name):
            return _INVALID_SNAP
        return self._act("snapshot", self.spec.vm_name, name)

    def restore(self, name: str) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        if not valid_snapshot_name(name):
            return _INVALID_SNAP
        return self._act("revertToSnapshot", self.spec.vm_name, name)

    def list_snapshots(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._vmrun("listSnapshots", self.spec.vm_name)
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        names = [ln.strip() for ln in run.out.splitlines() if ln.strip() and not ln.startswith("Total snapshots")]
        return VmResult(True, "unknown", "", names[:200])

    def ip(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._vmrun("getGuestIPAddress", self.spec.vm_name)
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        m = _IP.search(run.out)
        return VmResult(True, "unknown", "", m.group(1) if m else None)
