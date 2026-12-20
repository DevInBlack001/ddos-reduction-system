from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl.app import create_app

STATIC = Path(__file__).resolve().parents[1] / "static"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(token="tok123", repo_root=tmp_path, runs_dir=tmp_path / "runs"))


def test_index_is_served_with_a_valid_token(client):
    r = client.get("/?token=tok123")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "/static/app.js?token=tok123" in r.text and "__TOKEN__" not in r.text


def test_index_without_a_token_is_rejected(client):
    assert client.get("/").status_code == 401


def test_static_files_are_not_served_without_a_token(client):
    assert client.get("/static/app.js").status_code == 401


def test_static_file_with_token_is_served_uncached_with_the_right_type(client):
    r = client.get("/static/app.js?token=tok123")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    assert r.headers["cache-control"] == "no-store"
    assert client.get("/static/style.css?token=tok123").headers["content-type"].startswith("text/css")


def test_unknown_and_traversal_static_names_return_404(client):
    assert client.get("/static/nope.js?token=tok123").status_code == 404
    assert client.get("/static/..%2Fapp.py?token=tok123").status_code == 404


def test_index_sets_a_content_security_policy_and_no_referrer(client):
    r = client.get("/?token=tok123")
    assert "script-src 'self'" in r.headers["content-security-policy"]
    assert "connect-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["referrer-policy"] == "no-referrer"


def test_app_js_never_uses_innerhtml_or_other_markup_sinks():
    js = (STATIC / "app.js").read_text()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in js, sink


def test_static_files_make_no_external_requests():
    for name in ("index.html", "app.js", "style.css"):
        text = (STATIC / name).read_text().replace("http://www.w3.org/2000/svg", "")
        assert "http://" not in text and "https://" not in text, name


def test_favicon_request_without_a_token_returns_204_with_no_body(client):
    r = client.get("/favicon.ico")
    assert r.status_code == 204 and r.content == b""
