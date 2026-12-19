import os
from pathlib import Path

from labctl.vms.detect import find_tool


def make_exec(path: Path, mode=0o755) -> Path:
    path.write_text("#!/bin/sh\n")
    path.chmod(mode)
    return path


def test_env_override_pointing_at_an_executable_is_found(tmp_path, monkeypatch):
    tool = make_exec(tmp_path / "virsh")
    monkeypatch.setenv("LABCTL_X", str(tool))
    info = find_tool("virsh", "LABCTL_X", [])
    assert info.state == "found" and info.path == str(tool)


def test_env_override_pointing_nowhere_reports_not_installed_without_falling_back(tmp_path, monkeypatch):
    fallback = make_exec(tmp_path / "virsh")
    monkeypatch.setenv("LABCTL_X", str(tmp_path / "missing"))
    info = find_tool("virsh", "LABCTL_X", [str(fallback)])
    assert info.state == "not_installed"


def test_non_executable_file_reports_permission_blocked(tmp_path, monkeypatch):
    tool = make_exec(tmp_path / "virsh", 0o644)
    monkeypatch.delenv("LABCTL_X", raising=False)
    info = find_tool("definitely-not-on-path-xyz", "LABCTL_X", [str(tool)])
    assert info.state == "permission_blocked"


def test_candidate_location_is_used_when_nothing_else_matches(tmp_path, monkeypatch):
    tool = make_exec(tmp_path / "vmrun")
    monkeypatch.delenv("LABCTL_X", raising=False)
    info = find_tool("definitely-not-on-path-xyz", "LABCTL_X", [str(tool)])
    assert info.state == "found" and info.path == str(tool)


def test_missing_tool_reports_not_installed(tmp_path, monkeypatch):
    monkeypatch.delenv("LABCTL_X", raising=False)
    info = find_tool("definitely-not-on-path-xyz", "LABCTL_X", [str(tmp_path / "nope")])
    assert info.state == "not_installed" and info.path is None
