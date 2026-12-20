from pathlib import Path

from fastapi.testclient import TestClient

from labctl.app import create_app


def make_client(tmp_path: Path) -> TestClient:
    app = create_app(token="tok", repo_root=tmp_path, runs_dir=tmp_path / "runs")
    return TestClient(app)


def test_request_without_token_is_rejected_with_401(tmp_path: Path):
    assert make_client(tmp_path).get("/api/health").status_code == 401


def test_request_with_wrong_token_is_rejected_with_401(tmp_path: Path):
    r = make_client(tmp_path).get("/api/health", headers={"X-Labctl-Token": "nope"})
    assert r.status_code == 401


def test_request_with_token_returns_200_on_health(tmp_path: Path):
    r = make_client(tmp_path).get("/api/health", headers={"X-Labctl-Token": "tok"})
    assert r.status_code == 200 and r.json() == {"ok": True}


def test_token_in_query_string_is_accepted(tmp_path: Path):
    assert make_client(tmp_path).get("/api/health?token=tok").status_code == 200
