from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl.app import create_app

FAKE = Path(__file__).parent / "fakebin" / "virsh"
H = {"X-Labctl-Token": "t"}


def make(tmp_path, conf: str | None, monkeypatch) -> TestClient:
    repo = tmp_path / "repo"
    (repo / "lab").mkdir(parents=True)
    if conf is not None:
        (repo / "lab" / "lab.conf").write_text(conf)
    monkeypatch.delenv("LABCTL_LAB_CONF", raising=False)
    monkeypatch.setenv("LABCTL_VIRSH", str(FAKE))
    monkeypatch.setenv("FAKE_STATE", str(tmp_path / "state"))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    return TestClient(create_app(token="t", repo_root=repo, runs_dir=tmp_path / "runs"))


CONF = (
    'VMS="gateway attacker"\n'
    'VM_gateway_DRIVER="libvirt"\nVM_gateway_NAME="flod-gw"\n'
    'VM_attacker_DRIVER="vbox"\nVM_attacker_NAME="flod-atk"\n'
)


def test_vms_lists_each_vm_with_state_and_capabilities(tmp_path, monkeypatch):
    (tmp_path / "state").write_text("running\n")
    c = make(tmp_path, CONF, monkeypatch)
    vms = {v["name"]: v for v in c.get("/api/vms", headers=H).json()["vms"]}
    assert vms["gateway"]["state"] == "running" and "snapshot" in vms["gateway"]["capabilities"]


def test_misconfigured_vm_is_listed_with_an_error_and_other_vms_still_work(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    vms = {v["name"]: v for v in c.get("/api/vms", headers=H).json()["vms"]}
    assert vms["attacker"]["state"] == "error" and "vbox" in vms["attacker"]["message"]
    assert vms["gateway"]["state"] == "stopped"


def test_missing_lab_conf_returns_an_empty_list_and_a_note(tmp_path, monkeypatch):
    c = make(tmp_path, None, monkeypatch)
    body = c.get("/api/vms", headers=H).json()
    assert body["vms"] == [] and "lab.conf" in body["note"]


def test_start_action_starts_the_vm(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    r = c.post("/api/vms/gateway/start", headers=H, json={})
    assert r.status_code == 200 and r.json()["state"] == "running"


def test_action_on_unknown_vm_returns_404(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    assert c.post("/api/vms/nope/start", headers=H, json={}).status_code == 404


def test_unknown_action_returns_400(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    assert c.post("/api/vms/gateway/format", headers=H, json={}).status_code == 400


def test_action_on_misconfigured_vm_returns_400_with_the_reason(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    r = c.post("/api/vms/attacker/start", headers=H, json={})
    assert r.status_code == 400 and "vbox" in r.json()["detail"]


def test_snapshot_action_passes_the_snapshot_name(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    ok = c.post("/api/vms/gateway/snapshot", headers=H, json={"snapshot": "clean-1"})
    bad = c.post("/api/vms/gateway/snapshot", headers=H, json={"snapshot": "a;b"})
    assert ok.status_code == 200 and bad.status_code == 200 and bad.json()["ok"] is False


def test_vm_routes_require_the_token(tmp_path, monkeypatch):
    c = make(tmp_path, CONF, monkeypatch)
    assert c.get("/api/vms").status_code == 401


def test_vms_are_discovered_from_libvirt_when_the_config_lists_none(tmp_path, monkeypatch):
    (tmp_path / "state").write_text("running\n")
    c = make(tmp_path, 'GW_HOST="root@192.0.2.1"\n', monkeypatch)
    body = c.get("/api/vms", headers=H).json()
    names = [v["name"] for v in body["vms"]]
    assert names == ["fedora", "attacker"]
    assert all(v["driver"] == "libvirt" and v["state"] == "running" for v in body["vms"])
