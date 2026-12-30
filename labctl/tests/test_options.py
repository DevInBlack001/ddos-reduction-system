import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl.app import create_app
from labctl.manifest import Entry, ManifestError, Param, _param, build_argv
from labctl.options import load_options

H = {"X-Labctl-Token": "t"}


def fake_repo(tmp_path: Path, body: str) -> Path:
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "make_benchmark_report.py").write_text(body)
    return tmp_path


DATES = 'import json\nprint(json.dumps([{"date": "2026-12-29", "count": 2}, {"date": "2026-12-30", "count": 1}]))\n'


def test_the_benchmark_dates_provider_lists_each_date_with_its_count(tmp_path):
    repo = fake_repo(tmp_path, DATES)
    options = load_options("benchmark_dates", repo)
    assert options == [{"value": "2026-12-29", "label": "2026-12-29 (2 benchmarks)"},
                       {"value": "2026-12-30", "label": "2026-12-30 (1 benchmark)"}]


def test_a_provider_that_prints_something_else_gives_an_empty_list(tmp_path):
    repo = fake_repo(tmp_path, 'print("not json")\n')
    assert load_options("benchmark_dates", repo) == []


def test_a_provider_ignores_rows_whose_date_is_not_a_date(tmp_path):
    repo = fake_repo(tmp_path, 'import json\nprint(json.dumps([{"date": "../etc", "count": 1}, {"date": "2026-12-30"}]))\n')
    assert load_options("benchmark_dates", repo) == [{"value": "2026-12-30", "label": "2026-12-30"}]


def test_the_options_route_needs_the_token_and_refuses_unknown_names(tmp_path):
    repo = fake_repo(tmp_path, DATES)
    client = TestClient(create_app(token="t", repo_root=repo, runs_dir=tmp_path / "runs"))
    assert client.get("/api/options/benchmark_dates").status_code == 401
    assert client.get("/api/options/anything_else", headers=H).status_code == 404
    body = client.get("/api/options/benchmark_dates", headers=H).json()
    assert [o["value"] for o in body["options"]] == ["2026-12-29", "2026-12-30"]


def test_an_unknown_option_list_name_in_a_manifest_is_refused():
    with pytest.raises(ManifestError):
        _param({"name": "date", "type": "date", "flag": "--date", "options_from": "shell"}, "t")


def test_ticked_dates_become_one_date_flag_each(tmp_path):
    (tmp_path / "tool.py").write_text("")
    e = Entry(id="t", title="T", kind="script", command="tool.py",
              params=[Param(name="date", type="date", flag="--date", multiple=True)])
    argv = build_argv(e, {"date": ["2026-12-29", "2026-12-30"]}, tmp_path)
    assert argv[-4:] == ["--date", "2026-12-29", "--date", "2026-12-30"]


def test_a_value_that_is_not_a_date_is_refused(tmp_path):
    (tmp_path / "tool.py").write_text("")
    e = Entry(id="t", title="T", kind="script", command="tool.py",
              params=[Param(name="date", type="date", flag="--date", multiple=True)])
    with pytest.raises(ManifestError):
        build_argv(e, {"date": ["yesterday"]}, tmp_path)
