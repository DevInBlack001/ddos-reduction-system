from pathlib import Path

import pytest

from labctl.config import VmSpec
from labctl.vms.libvirt import LibvirtDriver

FAKE = Path(__file__).parent / "fakebin" / "virsh"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("LABCTL_VIRSH", str(FAKE))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("FAKE_STATE", str(tmp_path / "state"))
    monkeypatch.delenv("FAKE_FAIL", raising=False)
    return tmp_path


def spec(name="flod-gw") -> VmSpec:
    return VmSpec(name="gateway", driver="libvirt", vm_name=name, host="", key="")


def calls(env) -> list[list[str]]:
    text = (env / "log").read_text() if (env / "log").exists() else ""
    return [line.rstrip("\n").split("\x1f")[:-1] for line in text.splitlines() if line]


@pytest.mark.parametrize(
    "text,state",
    [("running", "running"), ("shut off", "stopped"), ("paused", "paused"), ("crashed", "unknown")],
)
def test_status_maps_virsh_states_to_vm_states(env, text, state):
    (env / "state").write_text(text + "\n")
    assert LibvirtDriver(spec()).status().state == state


def test_start_on_a_running_vm_reports_ok_without_calling_start(env):
    (env / "state").write_text("running\n")
    result = LibvirtDriver(spec()).start()
    assert result.ok and result.state == "running"
    assert not any("start" in c for c in calls(env))


def test_start_on_a_stopped_vm_runs_virsh_start_and_reports_running(env):
    (env / "state").write_text("shut off\n")
    result = LibvirtDriver(spec()).start()
    assert result.ok and result.state == "running"


def test_stop_requests_shutdown_and_force_stop_destroys(env):
    (env / "state").write_text("running\n")
    d = LibvirtDriver(spec())
    assert d.stop().ok
    (env / "state").write_text("running\n")
    assert d.force_stop().ok
    verbs = [c[2] if c[0] == "-c" else c[0] for c in calls(env)]
    assert "shutdown" in verbs and "destroy" in verbs


def test_missing_virsh_reports_not_installed(env, monkeypatch):
    monkeypatch.setenv("LABCTL_VIRSH", str(env / "no-such-virsh"))
    result = LibvirtDriver(spec()).status()
    assert result.state == "not_installed" and not result.ok


def test_virsh_without_permission_reports_permission_blocked(env, monkeypatch):
    monkeypatch.setenv("FAKE_FAIL", "error: authentication failed: access denied by policy")
    result = LibvirtDriver(spec()).status()
    assert result.state == "permission_blocked" and not result.ok


def test_vm_name_with_shell_characters_is_passed_as_one_argument(env):
    name = 'a b;$(id) "x"'
    LibvirtDriver(spec(name)).status()
    assert name in calls(env)[0]


def test_vm_name_starting_with_a_dash_is_refused(env):
    result = LibvirtDriver(spec("--connect")).start()
    assert not result.ok and calls(env) == []


def test_snapshot_name_with_unsafe_characters_is_refused(env):
    result = LibvirtDriver(spec()).snapshot("a;b")
    assert not result.ok and calls(env) == []


def test_snapshot_and_restore_use_the_given_name(env):
    d = LibvirtDriver(spec())
    assert d.snapshot("clean-1").ok and d.restore("clean-1").ok
    flat = [a for c in calls(env) for a in c]
    assert "snapshot-create-as" in flat and "snapshot-revert" in flat and "clean-1" in flat


def test_list_snapshots_returns_names(env):
    assert LibvirtDriver(spec()).list_snapshots().data == ["snap1", "snap2"]


def test_ip_returns_the_first_ipv4_address(env):
    assert LibvirtDriver(spec()).ip().data == "192.0.2.55"
