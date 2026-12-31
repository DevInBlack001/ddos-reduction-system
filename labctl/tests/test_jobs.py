import json
import os
import shutil
import time
from pathlib import Path

import pytest

from labctl.jobs import JobBusy, JobManager
from labctl.manifest import Entry

FIX = Path(__file__).parent / "fixtures"
BASH = shutil.which("bash")


def entry(name="t", outputs=None) -> Entry:
    return Entry(id=name, title=name, kind="script", command="x", outputs=outputs or [])


def run(mgr: JobManager, script: str, *args: str, e: Entry | None = None, params=None):
    job = mgr.start(e or entry(), [BASH, str(FIX / script), *args], params or {})
    assert job.wait(15), "job did not finish"
    return job


def test_job_records_exit_code_and_log_for_a_failing_script(tmp_path):
    mgr = JobManager(tmp_path / "runs", tmp_path)
    job = run(mgr, "fail.sh", params={"a": "1"})
    assert job.status == "failed" and job.exit_code == 3
    assert "oops" in (job.run_dir / "log.txt").read_text()
    assert json.loads((job.run_dir / "result.json").read_text())["status"] == "failed"
    assert json.loads((job.run_dir / "params.json").read_text()) == {"a": "1"}


def test_successful_job_is_marked_done(tmp_path):
    job = run(JobManager(tmp_path / "runs", tmp_path), "ok.sh")
    assert job.status == "done" and job.exit_code == 0


def test_second_job_while_one_runs_is_refused(tmp_path):
    mgr = JobManager(tmp_path / "runs", tmp_path)
    first = mgr.start(entry(), [BASH, str(FIX / "slow.sh")], {})
    try:
        with pytest.raises(JobBusy):
            mgr.start(entry(), [BASH, str(FIX / "ok.sh")], {})
    finally:
        mgr.cancel(first.id)
        first.wait(15)


def test_progress_marker_updates_progress_and_is_kept_in_the_log(tmp_path):
    job = run(JobManager(tmp_path / "runs", tmp_path), "progress.sh")
    assert job.progress == (3, 3)
    assert "##FLOD progress 2/3" in (job.run_dir / "log.txt").read_text()


def test_silent_script_finishes_with_empty_log(tmp_path):
    job = run(JobManager(tmp_path / "runs", tmp_path), "silent.sh")
    assert job.status == "done"
    assert (job.run_dir / "log.txt").read_text() == ""
    assert [ev for ev in job.events_after(0) if ev[1] == "log"] == []


def test_log_view_is_capped_but_full_log_stays_on_disk(tmp_path):
    job = run(JobManager(tmp_path / "runs", tmp_path), "flood.sh")
    viewed = sum(len(ev[2]) for ev in job.events_after(0) if ev[1] == "log")
    assert viewed <= 1_100_000
    assert (job.run_dir / "log.txt").stat().st_size >= 3_000_000
    assert job.dropped_bytes > 0


def test_cancel_ends_the_whole_process_group(tmp_path):
    mgr = JobManager(tmp_path / "runs", tmp_path, kill_grace=1.0)
    pidfile = tmp_path / "child.pid"
    job = mgr.start(entry(), [BASH, str(FIX / "spawn_children.sh"), str(pidfile)], {})
    for _ in range(50):
        if pidfile.exists() and pidfile.read_text().strip():
            break
        time.sleep(0.1)
    child = int(pidfile.read_text())
    mgr.cancel(job.id)
    assert job.wait(15) and job.status == "cancelled"
    for _ in range(50):
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            return
        time.sleep(0.1)
    pytest.fail("child process survived cancel")


def test_declared_outputs_are_copied_into_the_run_folder(tmp_path):
    mgr = JobManager(tmp_path / "runs", tmp_path)
    out = tmp_path / "out.txt"
    job = run(mgr, "writes_output.sh", str(out), e=entry(outputs=["out.txt"]))
    assert (job.run_dir / "outputs" / "out.txt").read_text() == "data\n"


def test_a_wildcard_output_copies_only_the_newest_file_written_during_the_job(tmp_path):
    old = tmp_path / "results" / "session_1" / "benchmark_report.pdf"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"%PDF-old")
    os.utime(old, (1, 1))
    mgr = JobManager(tmp_path / "runs", tmp_path)
    new = tmp_path / "results" / "session_2" / "benchmark_report.pdf"
    new.parent.mkdir(parents=True)
    new.write_bytes(b"%PDF-new")
    job = run(mgr, "ok.sh", e=entry(outputs=["results/session_*/benchmark_report.pdf"]))
    assert (job.run_dir / "outputs" / "benchmark_report.pdf").read_bytes() == b"%PDF-new"


def test_a_wildcard_output_with_dot_dot_is_ignored(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "secret.pdf").write_bytes(b"%PDF-secret")
    mgr = JobManager(tmp_path / "runs", repo)
    job = run(mgr, "ok.sh", e=entry(outputs=["../*.pdf"]))
    assert not (job.run_dir / "outputs").exists()


def test_outputs_outside_the_repository_are_not_copied(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("s")
    mgr = JobManager(tmp_path / "runs", repo)
    job = run(mgr, "ok.sh", e=entry(outputs=["../secret.txt"]))
    assert not (job.run_dir / "outputs").exists() or not list((job.run_dir / "outputs").iterdir())


def test_list_runs_returns_newest_first(tmp_path):
    mgr = JobManager(tmp_path / "runs", tmp_path)
    a = run(mgr, "ok.sh", e=entry("first"))
    time.sleep(1.1)
    b = run(mgr, "ok.sh", e=entry("second"))
    assert [r["id"] for r in mgr.list_runs()][:2] == [b.id, a.id]
