"""Option lists for form fields.

A manifest parameter can name a provider with `options_from`. The provider is a
fixed command in this table (no part of it comes from the request), run with the
repository's own script and a short timeout. Its output is JSON, a list of
{"date": ..., "count": ...} rows, returned to the form as tick boxes.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

PROVIDERS = {
    "benchmark_dates": ("scripts/make_benchmark_report.py", "--list-dates"),
}
OUTPUT_CAP = 65536
TIMEOUT_SECS = 30
MAX_OPTIONS = 500
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def load_options(name: str, repo_root: Path) -> list[dict]:
    """[{"value", "label"}] for a provider, or an empty list when it cannot run."""
    if name not in PROVIDERS:
        raise KeyError(name)
    script, arg = PROVIDERS[name]
    path = (repo_root / script).resolve()
    if repo_root.resolve() not in path.parents or not path.is_file():
        return []
    try:
        done = subprocess.run([sys.executable, str(path), arg], cwd=str(repo_root), capture_output=True,
                              timeout=TIMEOUT_SECS, check=False)
        rows = json.loads(done.stdout[:OUTPUT_CAP].decode("utf-8", "replace")) if done.returncode == 0 else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    options = []
    for row in rows[:MAX_OPTIONS] if isinstance(rows, list) else []:
        day = row.get("date") if isinstance(row, dict) else None
        if isinstance(day, str) and _DATE.match(day):
            count = row.get("count")
            label = f"{day} ({count} benchmark{'s' if count != 1 else ''})" if isinstance(count, int) else day
            options.append({"value": day, "label": label})
    return options
