import importlib.util
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def _generator():
    spec = importlib.util.spec_from_file_location("make_labctl_reference", REPO / "scripts" / "make_labctl_reference.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_docs_reference_table_matches_the_manifest():
    gen = _generator()
    committed = (REPO / "docs" / "labctl-reference.md").read_text()
    assert committed == gen.summary(gen.load()), (
        "docs/labctl-reference.md is out of date: run scripts/make_labctl_reference.py --summary docs/labctl-reference.md"
    )


def test_reference_lists_every_visible_entry_with_its_command_line():
    gen = _generator()
    entries = gen.load()
    text = gen.detail(entries)
    for e in entries:
        if e.get("hidden"):
            continue
        assert f"### {e['title']}" in text
        assert gen.command_line(e) in text


def test_command_line_puts_positional_values_in_order_before_flags():
    gen = _generator()
    entry = {
        "command": "scripts/x.sh",
        "params": [
            {"name": "mode", "flag": "--mode"},
            {"name": "second", "position": 2},
            {"name": "first", "position": 1},
        ],
    }
    assert gen.command_line(entry) == "bash scripts/x.sh <first> <second> --mode <mode>"
