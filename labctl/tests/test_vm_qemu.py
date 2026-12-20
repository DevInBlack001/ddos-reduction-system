import os
import shlex
import signal
import subprocess
import time
from pathlib import Path

import pytest

from labctl.config import QemuSpec, VmSpec
from labctl.vms.qemu import QemuDriver

FAKE = Path(__file__).parent / "fakebin" / "qemu-system-fake"


def make(tmp_path, *extra, cmd=None) -> QemuDriver:
    pid, sock, log = tmp_path / "vm.pid", tmp_path / "vm.sock", tmp_path / "vm.log"
    launch = cmd or " ".join(shlex.quote(str(x)) for x in (FAKE, pid, sock, log, *extra))
    spec = VmSpec("gateway", "qemu", "flod-gw", "", "", QemuSpec(launch, str(pid), str(sock)))
    return QemuDriver(spec, start_timeout=10, quit_wait=1.0)


@pytest.fixture(autouse=True)
def reap(tmp_path):
    yield
    pidfile = tmp_path / "vm.pid"
    try:
        pid = int(pidfile.read_text())
        if b"qemu-system-fake" in Path(f"/proc/{pid}/cmdline").read_bytes():
            os.kill(pid, signal.SIGKILL)
    except (OSError, ValueError):
        pass


def wait_for(fn, seconds=5):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.1)
    return False


def logged(tmp_path) -> str:
    p = tmp_path / "vm.log"
    return p.read_text() if p.exists() else ""


def test_start_creates_pidfile_and_reports_running(tmp_path):
    d = make(tmp_path)
    result = d.start()
    assert result.ok and result.state == "running"
    assert (tmp_path / "vm.pid").read_text().strip().isdigit()


def test_start_on_a_running_vm_reports_ok_without_launching_again(tmp_path):
    d = make(tmp_path)
    d.start()
    first = (tmp_path / "vm.pid").read_text()
    result = d.start()
    assert result.ok and (tmp_path / "vm.pid").read_text() == first


def test_stale_pidfile_reports_stopped(tmp_path):
    (tmp_path / "vm.pid").write_text("4194000")
    assert make(tmp_path).status().state == "stopped"


def test_pidfile_naming_a_live_process_that_is_not_qemu_reports_stopped(tmp_path):
    other = subprocess.Popen(["sleep", "30"])
    try:
        (tmp_path / "vm.pid").write_text(str(other.pid))
        assert make(tmp_path).status().state == "stopped"
    finally:
        other.kill()
        other.wait()


def test_pidfile_that_is_a_symlink_is_refused(tmp_path):
    (tmp_path / "real.pid").write_text("1")
    (tmp_path / "vm.pid").symlink_to(tmp_path / "real.pid")
    result = make(tmp_path).status()
    assert not result.ok and "symlink" in result.message


def test_stop_sends_powerdown_over_qmp(tmp_path):
    d = make(tmp_path)
    d.start()
    assert d.stop().ok
    assert "system_powerdown" in logged(tmp_path)
    assert wait_for(lambda: d.status().state == "stopped")


def test_force_stop_ends_a_process_ignoring_qmp(tmp_path):
    d = make(tmp_path, "ignore")
    d.start()
    result = d.force_stop()
    assert result.ok and result.state == "stopped"


def test_stop_when_the_qmp_socket_is_missing_returns_an_error_result(tmp_path):
    d = make(tmp_path)
    d.start()
    (tmp_path / "vm.sock").unlink()
    result = d.stop()
    assert not result.ok and "QMP" in result.message


def test_snapshot_and_restore_send_savevm_and_loadvm(tmp_path):
    d = make(tmp_path)
    d.start()
    assert d.snapshot("clean-1").ok and d.restore("clean-1").ok
    text = logged(tmp_path)
    assert "savevm clean-1" in text and "loadvm clean-1" in text


def test_list_snapshots_parses_the_info_snapshots_table(tmp_path):
    d = make(tmp_path)
    d.start()
    assert d.list_snapshots().data == ["snap1", "clean-2"]


def test_unsafe_snapshot_name_is_refused(tmp_path):
    d = make(tmp_path)
    d.start()
    assert not d.snapshot("a b").ok and "savevm" not in logged(tmp_path)


def test_launch_spec_with_unbalanced_quote_is_a_misconfiguration_not_a_crash(tmp_path):
    result = make(tmp_path, cmd='qemu-system-x86_64 -name "oops').start()
    assert not result.ok and result.state == "error"


def test_launch_command_that_is_not_a_qemu_binary_is_refused(tmp_path):
    marker = tmp_path / "ran"
    result = make(tmp_path, cmd=f"/bin/touch {marker}").start()
    assert not result.ok and not marker.exists()


def test_ip_is_not_a_supported_action(tmp_path):
    assert "ip" not in make(tmp_path).capabilities()


def test_start_returns_only_after_the_qmp_socket_exists(tmp_path):
    d = make(tmp_path, "slowsock")
    assert d.start().ok
    assert d.stop().ok
