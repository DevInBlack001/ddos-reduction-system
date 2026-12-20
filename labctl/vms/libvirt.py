import os
import re

from labctl.config import VmSpec
from labctl.vms.base import (
    ALL_ACTIONS, VmResult, classify_failure, run_tool, tool_missing,
    valid_snapshot_name, valid_vm_name,
)
from labctl.vms.detect import find_tool

_STATES = {"running": "running", "shut off": "stopped", "paused": "paused"}
_IPV4 = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})/")


class LibvirtDriver:
    def __init__(self, spec: VmSpec):
        self.spec = spec

    def capabilities(self) -> set[str]:
        return set(ALL_ACTIONS)

    def _virsh(self, *args: str):
        info = find_tool("virsh", "LABCTL_VIRSH", ["/usr/bin/virsh", "/usr/local/bin/virsh"])
        if info.state != "found":
            return tool_missing(info), None
        uri = os.environ.get("LABCTL_LIBVIRT_URI", "qemu:///system")
        return None, run_tool([info.path, "-c", uri, *args])

    def _checked(self) -> VmResult | None:
        if not valid_vm_name(self.spec.vm_name):
            return VmResult(False, "error", "invalid VM name")
        return None

    def status(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._virsh("domstate", self.spec.vm_name)
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        text = run.out.strip()
        return VmResult(True, _STATES.get(text, "unknown"), text)

    def _act(self, verb: str, done_state: str | None) -> VmResult:
        missing, run = self._virsh(verb, self.spec.vm_name)
        if missing:
            return missing
        if run.rc != 0:
            return classify_failure(run)
        state = self.status()
        return VmResult(True, state.state if state.ok else (done_state or "unknown"), run.out.strip()[:200])

    def start(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        current = self.status()
        if current.state == "running":
            return VmResult(True, "running", "already running")
        if not current.ok and current.state != "unknown":
            return current
        return self._act("start", "running")

    def stop(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        current = self.status()
        if current.state == "stopped":
            return VmResult(True, "stopped", "already stopped")
        if not current.ok and current.state != "unknown":
            return current
        return self._act("shutdown", None)

    def force_stop(self) -> VmResult:
        bad = self._checked()
        return bad or self._act("destroy", "stopped")

    def snapshot(self, name: str) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        if not valid_snapshot_name(name):
            return VmResult(False, "error", "snapshot names use letters, digits, dot, dash, underscore")
        missing, run = self._virsh("snapshot-create-as", self.spec.vm_name, name)
        if missing:
            return missing
        return classify_failure(run) if run.rc else VmResult(True, "unknown", run.out.strip()[:200])

    def restore(self, name: str) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        if not valid_snapshot_name(name):
            return VmResult(False, "error", "snapshot names use letters, digits, dot, dash, underscore")
        missing, run = self._virsh("snapshot-revert", self.spec.vm_name, name)
        if missing:
            return missing
        return classify_failure(run) if run.rc else VmResult(True, "unknown", run.out.strip()[:200])

    def list_snapshots(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._virsh("snapshot-list", self.spec.vm_name, "--name")
        if missing:
            return missing
        if run.rc:
            return classify_failure(run)
        names = [ln.strip() for ln in run.out.splitlines() if ln.strip()][:200]
        return VmResult(True, "unknown", "", names)

    def ip(self) -> VmResult:
        bad = self._checked()
        if bad:
            return bad
        missing, run = self._virsh("domifaddr", self.spec.vm_name)
        if missing:
            return missing
        if run.rc:
            return classify_failure(run)
        m = _IPV4.search(run.out)
        return VmResult(True, "unknown", "", m.group(1) if m else None)


def discover(skip_prefixes: tuple[str, ...] = ("flare",)) -> list[str]:
    """Names of the libvirt domains on this host, for a lab.conf without VMS."""
    info = find_tool("virsh", "LABCTL_VIRSH", ["/usr/bin/virsh", "/usr/local/bin/virsh"])
    if info.state != "found":
        return []
    uri = os.environ.get("LABCTL_LIBVIRT_URI", "qemu:///system")
    run = run_tool([info.path, "-c", uri, "list", "--all", "--name"])
    if run.rc != 0:
        return []
    names = [n.strip() for n in run.out.splitlines() if n.strip()]
    return [n for n in names if valid_vm_name(n) and not n.startswith(skip_prefixes)]
