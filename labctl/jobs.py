"""Runs one script at a time and records the run under runs/."""
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import threading
import time
from datetime import datetime
from pathlib import Path

from labctl.manifest import Entry

VIEW_CAP_BYTES = 1_000_000
LINE_CAP = 8192
READ_CHUNK = 65536
MAX_OUTPUT_COPY = 256 * 1024 * 1024
_MARKER = re.compile(r"^##FLOD progress (\d+)/(\d+)\s*$")


class JobBusy(RuntimeError):
    pass


class Job:
    def __init__(self, job_id: str, entry_id: str, run_dir: Path, params: dict):
        self.id = job_id
        self.entry_id = entry_id
        self.run_dir = run_dir
        self.params = params
        self.status = "running"
        self.exit_code: int | None = None
        self.started = time.time()
        self.ended: float | None = None
        self.progress: tuple[int, int] | None = None
        self.dropped_bytes = 0
        self._events: list[tuple[int, str, str]] = []
        self._seq = 0
        self._view_bytes = 0
        self._lock = threading.Lock()
        self._done = threading.Event()
        self.cancel_requested = False
        self.proc: subprocess.Popen | None = None

    def add_event(self, kind: str, data: str) -> None:
        with self._lock:
            self._seq += 1
            self._events.append((self._seq, kind, data))
            if kind == "log":
                self._view_bytes += len(data)
                while self._view_bytes > VIEW_CAP_BYTES and self._events:
                    old = self._events.pop(0)
                    if old[1] == "log":
                        self._view_bytes -= len(old[2])
                        self.dropped_bytes += len(old[2])

    def events_after(self, seq: int) -> list[tuple[int, str, str]]:
        with self._lock:
            return [ev for ev in self._events if ev[0] > seq]

    def wait(self, timeout: float | None = None) -> bool:
        return self._done.wait(timeout)

    @property
    def finished(self) -> bool:
        return self._done.is_set()

    def summary(self) -> dict:
        return {
            "id": self.id,
            "entry_id": self.entry_id,
            "status": self.status,
            "exit_code": self.exit_code,
            "started": self.started,
            "ended": self.ended,
            "progress": list(self.progress) if self.progress else None,
        }


class JobManager:
    def __init__(self, runs_dir: Path, repo_root: Path | None = None, kill_grace: float = 5.0):
        self.runs_dir = runs_dir
        self.repo_root = repo_root
        self.kill_grace = kill_grace
        self._jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def start(self, entry: Entry, argv: list[str], params: dict) -> Job:
        with self._lock:
            if any(not j.finished for j in self._jobs.values()):
                raise JobBusy("a job is already running")
            self.runs_dir.mkdir(parents=True, exist_ok=True)
            stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            job_id = f"{stamp}-{entry.id}"
            run_dir = self.runs_dir / job_id
            n = 1
            while run_dir.exists():
                n += 1
                job_id = f"{stamp}-{entry.id}-{n}"
                run_dir = self.runs_dir / job_id
            run_dir.mkdir()
            (run_dir / "params.json").write_text(json.dumps(params))
            job = Job(job_id, entry.id, run_dir, params)
            self._jobs[job_id] = job
            job.proc = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                cwd=str(self.repo_root) if self.repo_root else None,
            )
        threading.Thread(target=self._pump, args=(job, entry), daemon=True).start()
        return job

    def running(self) -> Job | None:
        return next((j for j in self._jobs.values() if not j.finished), None)

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def cancel(self, job_id: str) -> None:
        job = self._jobs.get(job_id)
        if not job or job.finished or not job.proc:
            return
        job.cancel_requested = True
        try:
            os.killpg(job.proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return

        def escalate() -> None:
            if not job.wait(self.kill_grace):
                try:
                    os.killpg(job.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

        threading.Thread(target=escalate, daemon=True).start()

    def _pump(self, job: Job, entry: Entry) -> None:
        proc = job.proc
        pending = b""
        with open(job.run_dir / "log.txt", "wb") as log:
            for chunk in iter(lambda: proc.stdout.read1(READ_CHUNK), b""):
                log.write(chunk)
                log.flush()
                pending += chunk
                *lines, pending = pending.split(b"\n")
                if len(pending) > LINE_CAP * 4:
                    lines.append(pending)
                    pending = b""
                for raw in lines:
                    self._handle_line(job, raw.decode("utf-8", "replace"))
            if pending:
                self._handle_line(job, pending.decode("utf-8", "replace"))
        code = proc.wait()
        job.exit_code = code
        job.ended = time.time()
        if job.cancel_requested:
            job.status = "cancelled"
        else:
            job.status = "done" if code == 0 else "failed"
        self._copy_outputs(job, entry)
        (job.run_dir / "result.json").write_text(json.dumps({**job.summary(), "params": job.params}))
        job.add_event("status", job.status)
        job._done.set()

    def _handle_line(self, job: Job, line: str) -> None:
        m = _MARKER.match(line)
        if m:
            job.progress = (int(m.group(1)), int(m.group(2)))
            job.add_event("progress", f"{m.group(1)}/{m.group(2)}")
        job.add_event("log", line[:LINE_CAP] + "\n")

    def _copy_outputs(self, job: Job, entry: Entry) -> None:
        if not self.repo_root:
            return
        root = self.repo_root.resolve()
        for rel in entry.outputs:
            if "*" in rel:
                src = self._newest_match(root, rel, job.started)
                if src is None:
                    continue
            else:
                src = (root / rel)
            if src.is_symlink() or not src.is_file():
                continue
            real = src.resolve()
            if root not in real.parents or real.stat().st_size > MAX_OUTPUT_COPY:
                continue
            dest_dir = job.run_dir / "outputs"
            dest_dir.mkdir(exist_ok=True)
            shutil.copy2(real, dest_dir / real.name)

    @staticmethod
    def _newest_match(root: Path, pattern: str, since: float) -> Path | None:
        """Newest file matching a repository relative pattern that was written since the job started."""
        if pattern.startswith("/") or ".." in pattern.split("/"):
            return None
        best: tuple[float, Path] | None = None
        for p in root.glob(pattern):
            if p.is_symlink() or not p.is_file():
                continue
            mtime = p.stat().st_mtime
            if mtime >= since - 2 and (best is None or mtime > best[0]):
                best = (mtime, p)
        return best[1] if best else None

    def list_runs(self) -> list[dict]:
        runs = []
        if not self.runs_dir.is_dir():
            return runs
        for d in self.runs_dir.iterdir():
            result = d / "result.json"
            if d.is_dir() and result.is_file() and not result.is_symlink():
                try:
                    runs.append(json.loads(result.read_text()))
                except (OSError, ValueError):
                    continue
        runs.sort(key=lambda r: (r.get("started", 0), r.get("id", "")), reverse=True)
        return runs
