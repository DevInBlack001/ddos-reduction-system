from pathlib import Path

import pytest

from labctl.config import VmSpec
from labctl.vms.virtualbox import VirtualBoxDriver

FAKE = Path(__file__).parent / "fakebin" / "VBoxManage"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("LABCTL_VBOXMANAGE", str(FAKE))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("FAKE_STATE", str(tmp_path / "state"))
    monkeypatch.delenv("FAKE_FAIL", raising=False)
    return tmp_path


def spec(name="flod-gw") -> VmSpec:
    return VmSpec(name="gateway", driver="virtualbox", vm_name=name, host="", key="")


def calls(env) -> list[list[str]]:
    text = (env / "log").read_text() if (env / "log").exists() else ""
    return [line.rstrip("\n").split("\x1f")[:-1] for line in text.splitlines() if line]


@pytest.mark.parametrize(
    "text,state",
    [("running", "running"), ("poweroff", "stopped"), ("aborted", "stopped"), ("paused", "paused"), ("starting", "unknown")],
)
def test_status_maps_virtualbox_states_ignoring_the_stdout_warning(env, text, state):
    (env / "state").write_text(text + "\n")
    assert VirtualBoxDriver(spec()).status().state == state


def test_start_runs_headless_and_reports_running(env):
    result = VirtualBoxDriver(spec()).start()
    assert result.ok and result.state == "running"
    assert ["startvm", "flod-gw", "--type", "headless"] in calls(env)


def test_start_on_a_running_vm_does_not_call_startvm(env):
    (env / "state").write_text("running\n")
    assert VirtualBoxDriver(spec()).start().ok
    assert not any(c[0] == "startvm" for c in calls(env))


def test_stop_sends_acpi_power_button_and_force_stop_powers_off(env):
    (env / "state").write_text("running\n")
    d = VirtualBoxDriver(spec())
    assert d.stop().ok
    (env / "state").write_text("running\n")
    assert d.force_stop().ok
    flat = [c[2] for c in calls(env) if c[0] == "controlvm"]
    assert flat == ["acpipowerbutton", "poweroff"]


def test_restore_to_missing_snapshot_returns_an_error_result(env, monkeypatch):
    monkeypatch.setenv("FAKE_FAIL", "VBoxManage: error: Could not find a snapshot named 'nope'")
    result = VirtualBoxDriver(spec()).restore("nope")
    assert not result.ok and result.state == "error"


def test_list_snapshots_keeps_names_with_spaces(env):
    assert VirtualBoxDriver(spec()).list_snapshots().data == ["snap1", "snap two"]


def test_ip_reads_the_guest_property(env):
    assert VirtualBoxDriver(spec()).ip().data == "192.0.2.56"


def test_missing_tool_reports_not_installed(env, monkeypatch):
    monkeypatch.setenv("LABCTL_VBOXMANAGE", str(env / "nope"))
    assert VirtualBoxDriver(spec()).status().state == "not_installed"


def test_vm_name_with_a_leading_dash_or_unsafe_snapshot_is_refused(env):
    d = VirtualBoxDriver(spec("--evil"))
    assert not d.start().ok
    assert not VirtualBoxDriver(spec()).snapshot("a b;c").ok
    assert calls(env) == []
