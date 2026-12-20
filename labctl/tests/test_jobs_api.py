import json
import shutil
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl.app import create_app

FIX = Path(__file__).parent / "fixtures"
H = {"X-Labctl-Token": "t"}


@pytest.fixture
def client(tmp_path):
    repo = tmp_path / "repo"
    (repo / "labctl").mkdir(parents=True)
    for name in ("ok.sh", "slow.sh", "fail.sh"):
        shutil.copy(FIX / name, repo / name)
    (repo / "labctl" / "manifest.yaml").write_text(
        "entries:\n"
        "  - {id: ok, title: Ok, kind: script, command: ok.sh, group: g}\n"
        "  - {id: slow, title: Slow, kind: script, command: slow.sh, group: g}\n"
        "  - {id: risky, title: Risky, kind: script, command: ok.sh, group: g, dangerous: true}\n"
    )
    app = create_app(token="t", repo_root=repo, runs_dir=tmp_path / "runs")
    return TestClient(app)


def wait_done(client, job_id):
    for _ in range(100):
        j = client.get(f"/api/jobs/{job_id}", headers=H).json()
        if j["status"] != "running":
            return j
        time.sleep(0.1)
    pytest.fail("job did not finish")


def test_post_job_runs_the_entry_and_get_reports_the_result(client):
    r = client.post("/api/jobs", headers=H, json={"entry_id": "ok", "params": {}})
    assert r.status_code == 200
    assert wait_done(client, r.json()["id"])["status"] == "done"


def test_post_job_for_unknown_entry_returns_404(client):
    assert client.post("/api/jobs", headers=H, json={"entry_id": "nope"}).status_code == 404


def test_post_job_with_invalid_parameter_returns_400(client):
    r = client.post("/api/jobs", headers=H, json={"entry_id": "ok", "params": {"bogus": "1"}})
    assert r.status_code == 400


def test_dangerous_entry_requires_confirmation(client):
    assert client.post("/api/jobs", headers=H, json={"entry_id": "risky"}).status_code == 400
    r = client.post("/api/jobs", headers=H, json={"entry_id": "risky", "confirm": True})
    assert r.status_code == 200
    wait_done(client, r.json()["id"])


def test_second_job_while_one_runs_returns_409_and_cancel_ends_the_first(client):
    first = client.post("/api/jobs", headers=H, json={"entry_id": "slow"}).json()
    assert client.post("/api/jobs", headers=H, json={"entry_id": "ok"}).status_code == 409
    assert client.post(f"/api/jobs/{first['id']}/cancel", headers=H).status_code == 200
    assert wait_done(client, first["id"])["status"] == "cancelled"


def test_events_stream_carries_log_lines_and_a_final_status(client):
    job = client.post("/api/jobs", headers=H, json={"entry_id": "ok"}).json()
    seen = []
    with client.stream("GET", f"/api/jobs/{job['id']}/events", headers=H) as r:
        for line in r.iter_lines():
            if line.startswith("event:") or line.startswith("data:"):
                seen.append(line)
    text = "\n".join(seen)
    assert "event: log" in text and "hello" in text
    assert seen[-2:] == ["event: status", 'data: "done"']


def test_runs_lists_finished_runs(client):
    job = client.post("/api/jobs", headers=H, json={"entry_id": "ok"}).json()
    wait_done(client, job["id"])
    assert [r["id"] for r in client.get("/api/runs", headers=H).json()["runs"]] == [job["id"]]


def test_job_routes_require_the_token(client):
    assert client.post("/api/jobs", json={"entry_id": "ok"}).status_code == 401
    assert client.get("/api/runs").status_code == 401


def test_current_job_is_null_when_idle_and_the_running_job_otherwise(client):
    assert client.get("/api/jobs/current", headers=H).json() == {"job": None}
    first = client.post("/api/jobs", headers=H, json={"entry_id": "slow"}).json()
    try:
        assert client.get("/api/jobs/current", headers=H).json()["job"]["id"] == first["id"]
    finally:
        client.post(f"/api/jobs/{first['id']}/cancel", headers=H)
        wait_done(client, first["id"])
    assert client.get("/api/jobs/current", headers=H).json() == {"job": None}
