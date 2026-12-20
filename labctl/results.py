"""Bounded readers for CSV results. Nothing here loads a whole file."""
import csv
import io
import math
import os
from dataclasses import dataclass, field


@dataclass
class CsvView:
    columns: list[str]
    rows: list[list[str]]
    skipped_rows: int = 0
    truncated: bool = False
    clipped_columns: int = 0


@dataclass
class ColStats:
    count: int
    min: float
    max: float
    mean: float


@dataclass
class ColDelta:
    column: str
    mean_a: float
    mean_b: float
    delta: float
    pct: float | None = None


def _clip(value: str, max_field: int) -> str:
    return value if len(value) <= max_field else value[:max_field] + "..."


def read_csv(path, max_rows: int = 500, max_bytes: int = 2_000_000,
             max_field: int = 200, max_cols: int = 200) -> CsvView:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    truncated = len(raw) > max_bytes
    raw = raw[:max_bytes]
    if truncated:
        cut = raw.rfind(b"\n")
        raw = raw[: cut + 1] if cut >= 0 else b""
    reader = csv.reader(io.StringIO(raw.decode("utf-8", "replace"), newline=""))

    header: list[str] | None = None
    rows: list[list[str]] = []
    skipped = 0
    while True:
        try:
            row = next(reader)
        except StopIteration:
            break
        except csv.Error:
            skipped += 1
            continue
        if not row:
            continue
        if header is None:
            header = row
            continue
        if len(row) != len(header):
            skipped += 1
            continue
        if len(rows) >= max_rows:
            truncated = True
            break
        rows.append([_clip(v, max_field) for v in row[:max_cols]])
    header = header or []
    return CsvView(
        columns=[_clip(h, max_field) for h in header[:max_cols]],
        rows=rows,
        skipped_rows=skipped,
        truncated=truncated,
        clipped_columns=max(0, len(header) - max_cols),
    )


def column_summary(view: CsvView) -> dict[str, ColStats]:
    out: dict[str, ColStats] = {}
    for i, name in enumerate(view.columns):
        nums = []
        for row in view.rows:
            try:
                x = float(row[i])
            except ValueError:
                continue
            if math.isfinite(x):
                nums.append(x)
        if nums and len(nums) >= 0.8 * len([r for r in view.rows if r[i] != ""]):
            out[name] = ColStats(len(nums), min(nums), max(nums), sum(nums) / len(nums))
    return out


def compare(a: CsvView, b: CsvView) -> list[ColDelta]:
    sa, sb = column_summary(a), column_summary(b)
    deltas = []
    for name in a.columns:
        if name in sa and name in sb:
            delta = sb[name].mean - sa[name].mean
            pct = delta / abs(sa[name].mean) * 100 if sa[name].mean else None
            deltas.append(ColDelta(name, sa[name].mean, sb[name].mean, delta, pct))
    return deltas
