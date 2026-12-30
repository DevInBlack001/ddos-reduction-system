"""The list of things the dashboard may run, and argument building for them."""
import os
import re
import shutil
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

from labctl.options import PROVIDERS

KINDS = ("script", "task")
PARAM_TYPES = ("str", "int", "float", "bool", "path", "choice", "date")
_NAME = re.compile(r"^[a-z][a-z0-9_]*$")
_INT = re.compile(r"^-?\d+$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_VALUE_LEN = 4096


def export_dir() -> Path:
    """The one folder outside the repository a path parameter may name: ~/Downloads, or LABCTL_EXPORT_DIR."""
    return Path(os.environ.get("LABCTL_EXPORT_DIR") or os.path.expanduser("~/Downloads")).resolve()


class ManifestError(ValueError):
    pass


@dataclass
class Param:
    name: str
    type: str = "str"
    default: str | None = None
    choices: list[str] = field(default_factory=list)
    help: str = ""
    flag: str | None = None
    position: int | None = None
    required: bool = False
    multiple: bool = False
    options_from: str | None = None


@dataclass
class Entry:
    id: str
    title: str
    kind: str = "script"
    command: str = ""
    params: list[Param] = field(default_factory=list)
    needs: list[str] = field(default_factory=list)
    outputs: list[str] = field(default_factory=list)
    dangerous: bool = False
    hidden: bool = False
    group: str = ""
    description: str = ""

    def public(self) -> dict:
        return asdict(self)


def _param(raw: dict, entry_id: str) -> Param:
    try:
        p = Param(**raw)
    except TypeError as exc:
        raise ManifestError(f"{entry_id}: bad parameter fields: {exc}") from exc
    if not isinstance(p.name, str) or not _NAME.match(p.name):
        raise ManifestError(f"{entry_id}: bad parameter name '{p.name}'")
    if p.type not in PARAM_TYPES:
        raise ManifestError(f"{entry_id}.{p.name}: unknown type '{p.type}'")
    if p.type == "choice" and not p.choices:
        raise ManifestError(f"{entry_id}.{p.name}: choice needs choices")
    if p.options_from is not None and p.options_from not in PROVIDERS:
        raise ManifestError(f"{entry_id}.{p.name}: unknown option list '{p.options_from}'")
    if p.flag is None and p.position is None:
        raise ManifestError(f"{entry_id}.{p.name}: needs a flag or a position")
    if p.default is not None:
        p.default = str(p.default)
    return p


def load(path: Path) -> list[Entry]:
    with open(path, "rb") as fh:
        data = yaml.safe_load(fh.read(2_000_000)) or {}
    entries, seen = [], set()
    for raw in data.get("entries", []):
        raw = dict(raw)
        params = [_param(p, str(raw.get("id"))) for p in raw.pop("params", [])]
        try:
            e = Entry(params=params, **raw)
        except TypeError as exc:
            raise ManifestError(f"bad entry fields: {exc}") from exc
        if not _NAME.match(e.id.replace("-", "_")):
            raise ManifestError(f"bad entry id '{e.id}'")
        if e.id in seen:
            raise ManifestError(f"duplicate id '{e.id}'")
        seen.add(e.id)
        if e.kind not in KINDS:
            raise ManifestError(f"{e.id}: unknown kind '{e.kind}'")
        if e.kind == "script" and not e.command:
            raise ManifestError(f"{e.id}: script entries need a command")
        entries.append(e)
    return entries


def _check_value(e: Entry, p: Param, value: str, repo_root: Path, extra_roots) -> str:
    where = f"{e.id}.{p.name}"
    if len(value) > MAX_VALUE_LEN or "\x00" in value or "\n" in value:
        raise ManifestError(f"{where}: invalid value")
    if p.type == "int":
        if not _INT.match(value):
            raise ManifestError(f"{where}: expected an integer")
        return value
    if p.type == "float":
        try:
            float(value)
        except ValueError as exc:
            raise ManifestError(f"{where}: expected a number") from exc
        return value
    if p.type == "choice":
        if value not in p.choices:
            raise ManifestError(f"{where}: must be one of {', '.join(p.choices)}")
        return value
    if p.type == "date":
        if not _DATE.match(value):
            raise ManifestError(f"{where}: expected a date like 2026-12-30")
        return value
    if value.startswith("-"):
        raise ManifestError(f"{where}: value may not start with a dash")
    if p.type == "path":
        if value == "~" or value.startswith("~/"):
            value = os.path.expanduser(value)
        resolved = (repo_root / value).resolve()
        roots = [repo_root.resolve(), *(Path(r).resolve() for r in extra_roots), export_dir()]
        if not any(resolved == r or r in resolved.parents for r in roots):
            raise ManifestError(f"{where}: path is outside the repository and runs folder")
        return str(resolved)
    return value


def _launcher(script: Path) -> list[str]:
    if script.suffix == ".py":
        return [sys.executable, str(script)]
    if script.suffix == ".sh":
        bash = shutil.which("bash")
        if not bash:
            raise ManifestError("bash was not found")
        return [bash, str(script)]
    return [str(script)]


def build_argv(e: Entry, values: dict[str, str | list[str]], repo_root: Path, extra_roots=()) -> list[str]:
    if e.kind != "script":
        raise ManifestError(f"{e.id}: not a script entry")
    script = (repo_root / e.command).resolve()
    root = repo_root.resolve()
    if root not in script.parents or not script.is_file():
        raise ManifestError(f"{e.id}: command is not a file inside the repository")
    known = {p.name for p in e.params}
    for name in values:
        if name not in known:
            raise ManifestError(f"{e.id}: unknown parameter '{name}'")

    positional: dict[int, str | None] = {}
    flags: list[str] = []
    for p in e.params:
        raw = values.get(p.name)
        if p.multiple and isinstance(raw, list):
            items = [str(i) for i in raw if str(i) != ""]
            if not items and p.required:
                raise ManifestError(f"{e.id}.{p.name}: required")
            for item in items:
                flags += [p.flag, _check_value(e, p, item, repo_root, extra_roots)]
            continue
        if raw is None or raw == "":
            raw = p.default
        if raw is None or raw == "":
            if p.required:
                raise ManifestError(f"{e.id}.{p.name}: required")
            if p.position is not None:
                positional[p.position] = None
            continue
        raw = str(raw)
        if p.type == "bool":
            if raw.lower() in ("true", "1", "yes") and p.flag:
                flags.append(p.flag)
            continue
        checked = _check_value(e, p, raw, repo_root, extra_roots)
        if p.position is not None:
            positional[p.position] = checked
        else:
            flags += [p.flag, checked]

    args: list[str] = []
    gap = False
    for pos in sorted(positional):
        v = positional[pos]
        if v is None:
            gap = True
        elif gap:
            raise ManifestError(f"{e.id}: a later positional value needs the earlier one set")
        else:
            args.append(v)
    return _launcher(script) + args + flags
