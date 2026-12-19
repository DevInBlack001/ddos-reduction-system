"""Finds hypervisor tools and says why one is unusable."""
import os
import shutil
from dataclasses import dataclass


@dataclass
class ToolInfo:
    state: str  # found | not_installed | permission_blocked
    path: str | None
    detail: str


def _check(path: str) -> ToolInfo | None:
    if not os.path.exists(path):
        return None
    if os.path.isfile(path) and os.access(path, os.X_OK):
        return ToolInfo("found", path, "")
    return ToolInfo("permission_blocked", path, f"{path} exists but is not executable by this user")


def find_tool(name: str, env_var: str, candidates: list[str]) -> ToolInfo:
    override = os.environ.get(env_var)
    if override:
        hit = _check(override)
        if hit is None:
            return ToolInfo("not_installed", None, f"{env_var} points to {override}, which does not exist")
        return hit
    on_path = shutil.which(name)
    if on_path:
        return ToolInfo("found", on_path, "")
    for cand in candidates:
        hit = _check(cand)
        if hit is not None:
            return hit
    return ToolInfo("not_installed", None, f"{name} was not detected")
