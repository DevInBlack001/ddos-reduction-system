import re

from labctl.config import VmSpec
from labctl.vms.base import (
    ALL_ACTIONS, VmResult, classify_failure, run_tool, tool_missing,
    valid_snapshot_name, valid_vm_name,
)
from labctl.vms.detect import find_tool

_STATES = {"running": "running", "poweroff": "stopped", "aborted": "stopped", "saved": "stopped", "paused": "paused"}
_VMSTATE = re.compile(r'^VMState="([^"]*)"', re.M)
_SNAP = re.compile(r'^SnapshotName(?:-\d+)?="(.*)"$', re.M)
_IP = re.compile(r"^Value:\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$", re.M)
_INVALID_SNAP = VmResult(False, "error", "snapshot names use letters, digits, dot, dash, underscore")


class VirtualBoxDriver:
    def __init__(self, spec: VmSpec):
        self.spec = spec

    def capabilities(self) -> set[str]:
        return set(ALL_ACTIONS)

    def _vbox(self, *args: str):
        info = find_tool("VBoxManage", "LABCTL_VBOXMANAGE", ["/usr/bin/VBoxManage", "/usr/local/bin/VBoxManage"])
        if info.state != "found":
            return tool_missing(info), None
        return None, run_tool([info.path, *args])

    def _checked(self) -> VmResult | None:
        return None if valid_vm_name(self.spec.vm_name) else VmResult(False, "error", "invalid VM name")

    def status(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._vbox("showvminfo", self.spec.vm_name, "--machinereadable")
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        m = _VMSTATE.search(run.out)
        text = m.group(1) if m else ""
        return VmResult(True, _STATES.get(text, "unknown"), text)

    def _act(self, *args: str) -> VmResult:
        missing, run = self._vbox(*args)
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
        if not current.ok and current.state != "unknown":
            return current
        return self._act("startvm", self.spec.vm_name, "--type", "headless")

    def stop(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        current = self.status()
        if current.state == "stopped":
            return VmResult(True, "stopped", "already stopped")
        if not current.ok and current.state != "unknown":
            return current
        return self._act("controlvm", self.spec.vm_name, "acpipowerbutton")

    def force_stop(self) -> VmResult:
        return self._checked() or self._act("controlvm", self.spec.vm_name, "poweroff")

    def snapshot(self, name: str) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        if not valid_snapshot_name(name):
            return _INVALID_SNAP
        return self._act("snapshot", self.spec.vm_name, "take", name)

    def restore(self, name: str) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        if not valid_snapshot_name(name):
            return _INVALID_SNAP
        return self._act("snapshot", self.spec.vm_name, "restore", name)

    def list_snapshots(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._vbox("snapshot", self.spec.vm_name, "list", "--machinereadable")
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        return VmResult(True, "unknown", "", _SNAP.findall(run.out)[:200])

    def ip(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._vbox(
            "guestproperty", "get", self.spec.vm_name, "/VirtualBox/GuestInfo/Net/0/V4/IP"
        )
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        m = _IP.search(run.out)
        return VmResult(True, "unknown", "", m.group(1) if m else None)
