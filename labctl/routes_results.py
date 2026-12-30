import os
import re
from dataclasses import asdict
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import Response

from labctl.results import column_summary, compare, read_csv

RUN_ID = re.compile(r"^[0-9]{8}-[0-9]{6}-[A-Za-z0-9_-]{1,80}$")
TEXT_CAP = 200_000
MAX_LISTED = 500
DOWNLOAD_CAP = 64 * 1024 * 1024
DOWNLOAD_TYPES = {
    ".pdf": "application/pdf",
    ".csv": "text/csv",
    ".json": "application/json",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".svg": "image/svg+xml",
}


def run_dir(app: FastAPI, run_id: str) -> Path:
    if not RUN_ID.match(run_id):
        raise HTTPException(404, "unknown run")
    d = app.state.runs_dir / run_id
    if d.is_symlink() or not d.is_dir():
        raise HTTPException(404, "unknown run")
    return d


def run_file(app: FastAPI, run_id: str, name: str) -> Path:
    base = run_dir(app, run_id)
    parts = name.split("/")
    if not name or "\x00" in name or any(p in ("", ".", "..") for p in parts):
        raise HTTPException(400, "invalid file name")
    path = base
    for part in parts:
        path = path / part
        if path.is_symlink():
            raise HTTPException(400, "symlinks are not served")
    if not path.is_file():
        raise HTTPException(404, "unknown file")
    return path


def add_results_routes(app: FastAPI) -> None:
    dep = [Depends(app.state.require_token)]

    @app.get("/api/runs/{run_id}/files", dependencies=dep)
    def list_files(run_id: str) -> dict:
        base = run_dir(app, run_id)
        files = []
        for root, dirs, names in os.walk(base, followlinks=False):
            for n in sorted(names):
                p = Path(root) / n
                if not p.is_symlink() and p.is_file():
                    files.append({"name": str(p.relative_to(base)), "size": p.stat().st_size})
                if len(files) >= MAX_LISTED:
                    return {"files": files, "truncated": True}
        return {"files": files, "truncated": False}

    @app.get("/api/runs/{run_id}/download/{name:path}", dependencies=dep)
    def download_file(run_id: str, name: str) -> Response:
        path = run_file(app, run_id, name)
        if path.stat().st_size > DOWNLOAD_CAP:
            raise HTTPException(413, "file is too large to download")
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            raise HTTPException(400, "symlinks are not served")
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(DOWNLOAD_CAP + 1)
        filename = re.sub(r"[^A-Za-z0-9._-]", "_", path.name)
        headers = {
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
        return Response(data, media_type=DOWNLOAD_TYPES.get(path.suffix.lower(), "application/octet-stream"), headers=headers)

    @app.get("/api/runs/{run_id}/files/{name:path}", dependencies=dep)
    def read_file(run_id: str, name: str) -> dict:
        path = run_file(app, run_id, name)
        if path.suffix.lower() == ".pdf":
            return {"kind": "binary", "size": path.stat().st_size}
        if path.suffix.lower() == ".csv":
            view = read_csv(path, max_rows=5000)
            summary = {k: asdict(v) for k, v in column_summary(view).items()}
            return {"kind": "csv", "view": asdict(view), "summary": summary}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(TEXT_CAP + 1)
        return {
            "kind": "text",
            "text": raw[:TEXT_CAP].decode("utf-8", "replace"),
            "truncated": len(raw) > TEXT_CAP,
        }

    @app.get("/api/compare", dependencies=dep)
    def compare_runs(a: str, b: str, file: str) -> dict:
        va = read_csv(run_file(app, a, file), max_rows=5000)
        vb = read_csv(run_file(app, b, file), max_rows=5000)
        return {"deltas": [asdict(d) for d in compare(va, vb)]}
