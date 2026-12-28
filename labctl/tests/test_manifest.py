from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from labctl.app import create_app
from labctl.manifest import Entry, ManifestError, Param, build_argv, load

REPO = Path(__file__).resolve().parents[2]


def entry(params, command="tool.sh") -> Entry:
    return Entry(id="t", title="T", kind="script", command=command, params=params)


def fake_repo(tmp_path: Path, name="tool.sh") -> Path:
    (tmp_path / name).write_text("#!/usr/bin/env bash\n")
    return tmp_path


def test_build_argv_passes_values_with_shell_metacharacters_as_one_argument(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="msg", type="str", position=1, required=True)])
    argv = build_argv(e, {"msg": 'a b; $(id) "x"'}, repo)
    assert argv[-1] == 'a b; $(id) "x"' and len(argv) == 3


def test_build_argv_rejects_int_param_given_text(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="n", type="int", flag="--n")])
    with pytest.raises(ManifestError):
        build_argv(e, {"n": "12abc"}, repo)


def test_build_argv_rejects_choice_outside_choices(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="mode", type="choice", choices=["pcap", "kernel"], flag="--mode")])
    with pytest.raises(ManifestError):
        build_argv(e, {"mode": "other"}, repo)


def test_build_argv_rejects_command_outside_repository(tmp_path):
    repo = fake_repo(tmp_path)
    with pytest.raises(ManifestError):
        build_argv(entry([], command="../../bin/sh"), {}, repo)


def test_build_argv_rejects_value_starting_with_a_dash(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="msg", type="str", position=1, required=True)])
    with pytest.raises(ManifestError):
        build_argv(e, {"msg": "--rm-rf"}, repo)


def test_build_argv_rejects_unknown_parameter_names(tmp_path):
    repo = fake_repo(tmp_path)
    with pytest.raises(ManifestError):
        build_argv(entry([]), {"surprise": "1"}, repo)


def test_build_argv_orders_positionals_and_emits_flags_and_bools(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry(
        [
            Param(name="b", type="str", position=2, required=True),
            Param(name="a", type="str", position=1, required=True),
            Param(name="windows", type="int", flag="--windows", default="1000"),
            Param(name="partial", type="bool", flag="--partial"),
            Param(name="off", type="bool", flag="--off"),
        ]
    )
    argv = build_argv(e, {"a": "x", "b": "y", "partial": "true", "off": "false"}, repo)
    assert argv[2:] == ["x", "y", "--windows", "1000", "--partial"]


def test_build_argv_rejects_missing_required_parameter(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="a", type="str", position=1, required=True)])
    with pytest.raises(ManifestError):
        build_argv(e, {}, repo)


def test_build_argv_rejects_path_outside_repository_and_runs(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="p", type="path", position=1, required=True)])
    with pytest.raises(ManifestError):
        build_argv(e, {"p": "/etc/passwd"}, repo)
    (repo / "d.csv").write_text("x")
    assert build_argv(e, {"p": "d.csv"}, repo)[-1] == str((repo / "d.csv").resolve())


def test_load_rejects_duplicate_ids(tmp_path):
    f = tmp_path / "m.yaml"
    f.write_text(
        "entries:\n"
        "  - {id: a, title: A, kind: script, command: x.sh, group: g}\n"
        "  - {id: a, title: B, kind: script, command: y.sh, group: g}\n"
    )
    with pytest.raises(ManifestError):
        load(f)


def test_load_rejects_script_without_command(tmp_path):
    f = tmp_path / "m.yaml"
    f.write_text("entries:\n  - {id: a, title: A, kind: script, group: g}\n")
    with pytest.raises(ManifestError):
        load(f)


def test_every_script_in_scripts_and_lab_has_a_manifest_entry():
    skip = {"scripts/lib-toolchain.sh", "scripts/labctl.sh", "scripts/pin-block-map.sh",
            "lab/campaign/common.sh", "lab/campaign/progress.sh"}
    found = set()
    for pattern in ("scripts/*.sh", "scripts/*.py", "lab/*.sh", "lab/campaign/*.sh", "lab/cic_replay/*.sh"):
        found |= {str(p.relative_to(REPO)) for p in REPO.glob(pattern)}
    entries = load(REPO / "labctl" / "manifest.yaml")
    listed = {e.command for e in entries if e.kind == "script"}
    assert sorted(found - skip - listed) == []


def test_every_manifest_command_exists_inside_the_repository():
    for e in load(REPO / "labctl" / "manifest.yaml"):
        if e.kind == "script":
            assert (REPO / e.command).is_file(), e.command


def test_api_scripts_lists_visible_entries_only(tmp_path):
    (tmp_path / "labctl").mkdir()
    (tmp_path / "labctl" / "manifest.yaml").write_text(
        "entries:\n"
        "  - {id: a, title: A, kind: script, command: a.sh, group: g}\n"
        "  - {id: h, title: H, kind: script, command: h.sh, group: g, hidden: true}\n"
    )
    app = create_app(token="t", repo_root=tmp_path, runs_dir=tmp_path / "runs")
    r = TestClient(app).get("/api/scripts", headers={"X-Labctl-Token": "t"})
    assert [e["id"] for e in r.json()["entries"]] == ["a"]


def test_build_argv_repeats_a_flag_for_each_item_of_a_multiple_parameter(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="run", type="str", flag="--run", multiple=True, required=True)])
    argv = build_argv(e, {"run": ["a", "b c"]}, repo)
    assert argv[2:] == ["--run", "a", "--run", "b c"]


def test_build_argv_validates_every_item_of_a_multiple_parameter(tmp_path):
    repo = fake_repo(tmp_path)
    e = entry([Param(name="n", type="int", flag="--n", multiple=True)])
    with pytest.raises(ManifestError):
        build_argv(e, {"n": ["1", "x"]}, repo)


def test_load_reports_a_non_string_parameter_name_as_a_manifest_error(tmp_path):
    f = tmp_path / "m.yaml"
    f.write_text(
        "entries:\n"
        "  - id: a\n    title: A\n    kind: script\n    command: x.sh\n    group: g\n"
        "    params:\n      - {name: yes, type: bool, flag: --yes}\n"
    )
    with pytest.raises(ManifestError, match="name"):
        load(f)
