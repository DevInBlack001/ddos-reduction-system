from pathlib import Path

import pytest

from labctl.config import VmSpec
from labctl.vms.vmware import VmwareDriver

FAKE = Path(__file__).parent / "fakebin" / "vmrun"
VMX = "/vms/gw/gw.vmx"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("LABCTL_VMRUN", str(FAKE))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("FAKE_STATE", str(tmp_path / "state"))
    monkeypatch.delenv("FAKE_FAIL", raising=False)
    monkeypatch.delenv("LABCTL_VMWARE_TYPE", raising=False)
    return tmp_path


def spec(name=VMX) -> VmSpec:
    return VmSpec(name="gateway", driver="vmware", vm_name=name, host="", key="")


def calls(env) -> list[list[str]]:
    text = (env / "log").read_text() if (env / "log").exists() else ""
    return [line.rstrip("\n").split("\x1f")[:-1] for line in text.splitlines() if line]


def test_status_reports_running_when_the_vmx_is_listed_and_stopped_otherwise(env):
    d = VmwareDriver(spec())
    assert d.status().state == "stopped"
    (env / "state").write_text(VMX + "\n")
    assert d.status().state == "running"


def test_start_runs_without_a_gui_and_reports_running(env):
    result = VmwareDriver(spec()).start()
    assert result.ok and result.state == "running"
    assert ["-T", "ws", "start", VMX, "nogui"] in calls(env)


def test_start_on_a_running_vm_does_not_call_start(env):
    (env / "state").write_text(VMX + "\n")
    assert VmwareDriver(spec()).start().ok
    assert not any("start" in c for c in calls(env))


def test_stop_is_soft_and_force_stop_is_hard(env):
    (env / "state").write_text(VMX + "\n")
    d = VmwareDriver(spec())
    d.stop()
    (env / "state").write_text(VMX + "\n")
    d.force_stop()
    modes = [c[-1] for c in calls(env) if "stop" in c]
    assert modes == ["soft", "hard"]


def test_host_type_can_be_overridden_and_is_validated(env, monkeypatch):
    monkeypatch.setenv("LABCTL_VMWARE_TYPE", "fusion")
    VmwareDriver(spec()).status()
    assert calls(env)[0][:2] == ["-T", "fusion"]
    monkeypatch.setenv("LABCTL_VMWARE_TYPE", "evil")
    assert not VmwareDriver(spec()).status().ok


def test_restore_failure_returns_an_error_result(env, monkeypatch):
    monkeypatch.setenv("FAKE_FAIL", "Error: Cannot open VM: x, The virtual machine cannot be found")
    result = VmwareDriver(spec()).restore("nope")
    assert not result.ok and result.state == "error"


def test_list_snapshots_skips_the_total_line(env):
    assert VmwareDriver(spec()).list_snapshots().data == ["snap1", "snap two"]


def test_ip_returns_the_guest_address(env):
    assert VmwareDriver(spec()).ip().data == "192.0.2.57"


def test_vm_path_must_be_a_vmx_file_without_a_leading_dash(env):
    assert not VmwareDriver(spec("/vms/gw/gw.txt")).status().ok
    assert not VmwareDriver(spec("-x.vmx")).status().ok
    assert calls(env) == []
