import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl import setup as S
from labctl.app import create_app
from labctl.config import VmSpec, parse_lab_conf

FAKEBIN = Path(__file__).parent / "fakebin"
H = {"X-Labctl-Token": "t"}


def test_write_conf_refuses_a_symlink_target(tmp_path):
    real = tmp_path / "real.conf"
    real.write_text('VICTIM_PORT="1"\n')
    link = tmp_path / "lab.conf"
    link.symlink_to(real)
    with pytest.raises(S.ConfError):
        S.write_conf(link, {"VICTIM_PORT": "2"})
    assert real.read_text() == 'VICTIM_PORT="1"\n'


def test_write_conf_is_atomic_when_the_write_fails_midway(tmp_path, monkeypatch):
    conf = tmp_path / "lab.conf"
    conf.write_text('VICTIM_PORT="1"\n')

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        S.write_conf(conf, {"VICTIM_PORT": "2"})
    assert conf.read_text() == 'VICTIM_PORT="1"\n'
    assert [p.name for p in tmp_path.iterdir()] == ["lab.conf"]


def test_write_conf_keeps_comments_and_untouched_lines(tmp_path):
    conf = tmp_path / "lab.conf"
    conf.write_text('# note\nVICTIM_PORT="1"\nVICTIM_IP="$(echo hi)"\n')
    S.write_conf(conf, {"VICTIM_PORT": "2", "VICTIM_IP": "$(echo hi)"})
    text = conf.read_text()
    assert text.startswith("# note\n") and 'VICTIM_PORT="2"' in text and 'VICTIM_IP="$(echo hi)"' in text


def test_write_conf_appends_new_keys_and_removes_absent_ones(tmp_path):
    conf = tmp_path / "lab.conf"
    conf.write_text('VICTIM_PORT="1"\nVICTIM_IP="2"\n')
    S.write_conf(conf, {"VICTIM_PORT": "1", "VICTIM_HOST": "3"})
    assert parse_lab_conf(conf) == {"VICTIM_PORT": "1", "VICTIM_HOST": "3"}


@pytest.mark.parametrize("bad", ['$(touch x)', "`id`", 'a"b', "a\\b", "line1\nline2", "$OTHER"])
def test_write_conf_rejects_values_that_the_shell_would_interpret(tmp_path, bad):
    conf = tmp_path / "lab.conf"
    with pytest.raises(S.ConfError):
        S.write_conf(conf, {"VICTIM_PORT": bad})
    assert not conf.exists()


def test_write_conf_allows_a_home_prefix_and_creates_a_private_file(tmp_path):
    conf = tmp_path / "lab.conf"
    S.write_conf(conf, {"GW_KEY": "$HOME/.ssh/lab"})
    assert conf.read_text() == 'GW_KEY="$HOME/.ssh/lab"\n'
    assert oct(conf.stat().st_mode & 0o777) == "0o600"


def test_validate_conf_flags_a_vm_with_no_driver():
    errors = S.validate_conf({"VMS": "gateway", "VM_gateway_NAME": "x"})
    assert any(e.key == "VM_gateway_DRIVER" for e in errors)


def test_validate_conf_rejects_bad_keys_and_newlines():
    keys = {e.key for e in S.validate_conf({"bad key": "x", "OK": "a\nb"})}
    assert keys == {"bad key", "OK"}


def test_tool_report_lists_each_tool_state_separately(monkeypatch, tmp_path):
    monkeypatch.setenv("LABCTL_VIRSH", str(tmp_path / "missing"))
    nonexec = tmp_path / "vmrun"
    nonexec.write_text("x")
    monkeypatch.setenv("LABCTL_VMRUN", str(nonexec))
    monkeypatch.setenv("LABCTL_VBOXMANAGE", str(FAKEBIN / "VBoxManage"))
    states = {t.name: t.state for t in S.tool_report()}
    assert states["virsh"] == "not_installed"
    assert states["vmrun"] == "permission_blocked"
    assert states["VBoxManage"] == "found"


def test_check_host_runs_ssh_in_batch_mode_with_the_key(monkeypatch, tmp_path):
    monkeypatch.setenv("LABCTL_SSH", str(FAKEBIN / "ssh"))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.delenv("FAKE_FAIL", raising=False)
    spec = VmSpec("gateway", "libvirt", "gw", "root@192.0.2.10", "/keys/gw")
    result = S.check_host(spec)
    argv = (tmp_path / "log").read_text().rstrip("\n").split("\x1f")[:-1]
    assert result.ok and "BatchMode=yes" in argv and ["-i", "/keys/gw"] == argv[argv.index("-i"):argv.index("-i") + 2]
    assert argv[-3:] == ["--", "root@192.0.2.10", "true"]


def test_check_host_reports_an_authentication_failure_as_permission_blocked(monkeypatch, tmp_path):
    monkeypatch.setenv("LABCTL_SSH", str(FAKEBIN / "ssh"))
    monkeypatch.setenv("FAKE_FAIL", "root@192.0.2.10: Permission denied (publickey).")
    spec = VmSpec("gateway", "libvirt", "gw", "root@192.0.2.10", "")
    assert S.check_host(spec).state == "permission_blocked"


def test_check_host_refuses_a_host_starting_with_a_dash(monkeypatch, tmp_path):
    monkeypatch.setenv("LABCTL_SSH", str(FAKEBIN / "ssh"))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    spec = VmSpec("gateway", "libvirt", "gw", "-oProxyCommand=id", "")
    assert not S.check_host(spec).ok and not (tmp_path / "log").exists()


def make_client(tmp_path, monkeypatch, conf: str | None = None) -> TestClient:
    repo = tmp_path / "repo"
    (repo / "lab").mkdir(parents=True)
    if conf is not None:
        (repo / "lab" / "lab.conf").write_text(conf)
    monkeypatch.delenv("LABCTL_LAB_CONF", raising=False)
    monkeypatch.setenv("LABCTL_SSH", str(FAKEBIN / "ssh"))
    monkeypatch.delenv("FAKE_FAIL", raising=False)
    return TestClient(create_app(token="t", repo_root=repo, runs_dir=tmp_path / "runs"))


def test_api_setup_reports_tools_and_conf_sections(tmp_path, monkeypatch):
    c = make_client(tmp_path, monkeypatch, 'VMS="gateway"\nVM_gateway_DRIVER="libvirt"\n')
    body = c.get("/api/setup", headers=H).json()
    assert {t["name"] for t in body["tools"]} >= {"virsh", "VBoxManage", "vmrun", "ssh"}
    assert body["conf"]["exists"] and body["conf"]["values"]["VMS"] == "gateway"


def test_api_put_conf_validates_then_writes(tmp_path, monkeypatch):
    c = make_client(tmp_path, monkeypatch, None)
    bad = c.put("/api/setup/conf", headers=H, json={"values": {"VICTIM_PORT": "$(id)"}})
    assert bad.status_code == 400
    ok = c.put("/api/setup/conf", headers=H, json={"values": {"VICTIM_PORT": "1"}})
    assert ok.status_code == 200
    assert c.get("/api/setup", headers=H).json()["conf"]["values"] == {"VICTIM_PORT": "1"}


def test_api_check_unknown_vm_returns_404(tmp_path, monkeypatch):
    c = make_client(tmp_path, monkeypatch, 'VMS="gateway"\nVM_gateway_DRIVER="libvirt"\nGATEWAY_HOST="root@192.0.2.10"\n')
    assert c.post("/api/setup/check/nope", headers=H).status_code == 404
    assert c.post("/api/setup/check/gateway", headers=H).json()["ok"] is True


def test_setup_routes_require_the_token(tmp_path, monkeypatch):
    c = make_client(tmp_path, monkeypatch, None)
    assert c.get("/api/setup").status_code == 401
    assert c.put("/api/setup/conf", json={"values": {}}).status_code == 401


def test_write_conf_rejects_a_key_outside_the_allowlist(tmp_path):
    conf = tmp_path / "lab.conf"
    with pytest.raises(S.ConfError):
        S.write_conf(conf, {"BASH_ENV": "/tmp/x"})
    assert not conf.exists()


def test_validate_conf_flags_keys_outside_the_allowlist():
    keys = {e.key for e in S.validate_conf({"LD_PRELOAD": "x", "PATH": "y"})}
    assert keys == {"LD_PRELOAD", "PATH"}
