import json
import time

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from labctl.jobs import JobBusy, JobManager
from labctl.manifest import ManifestError, build_argv


class StartRequest(BaseModel):
    entry_id: str
    params: dict[str, str | list[str]] = Field(default_factory=dict)
    confirm: bool = False


def add_job_routes(app: FastAPI) -> None:
    dep = [Depends(app.state.require_token)]
    app.state.jobs = JobManager(app.state.runs_dir, app.state.repo_root)

    @app.post("/api/jobs", dependencies=dep)
    def start_job(req: StartRequest) -> dict:
        entry = next((e for e in app.state.entries if e.id == req.entry_id), None)
        if entry is None:
            raise HTTPException(404, "unknown entry")
        if entry.dangerous and not req.confirm:
            raise HTTPException(400, "this entry needs confirmation")
        try:
            argv = build_argv(entry, req.params, app.state.repo_root, [app.state.runs_dir])
        except ManifestError as exc:
            raise HTTPException(400, str(exc)) from exc
        try:
            job = app.state.jobs.start(entry, argv, req.params)
        except JobBusy as exc:
            raise HTTPException(409, str(exc)) from exc
        return job.summary()

    @app.get("/api/jobs/current", dependencies=dep)
    def current_job() -> dict:
        job = app.state.jobs.running()
        return {"job": job.summary() if job else None}

    @app.get("/api/jobs/{job_id}", dependencies=dep)
    def get_job(job_id: str) -> dict:
        job = app.state.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "unknown job")
        return job.summary()

    @app.post("/api/jobs/{job_id}/cancel", dependencies=dep)
    def cancel_job(job_id: str) -> dict:
        if app.state.jobs.get(job_id) is None:
            raise HTTPException(404, "unknown job")
        app.state.jobs.cancel(job_id)
        return {"ok": True}

    @app.get("/api/jobs/{job_id}/events", dependencies=dep)
    def job_events(job_id: str) -> StreamingResponse:
        job = app.state.jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "unknown job")

        def stream():
            last = 0
            while True:
                finished = job.finished
                for seq, kind, data in job.events_after(last):
                    last = seq
                    yield f"event: {kind}\ndata: {json.dumps(data)}\n\n"
                if finished and not job.events_after(last):
                    return
                time.sleep(0.1)

        return StreamingResponse(stream(), media_type="text/event-stream")

    @app.get("/api/runs", dependencies=dep)
    def runs() -> dict:
        return {"runs": app.state.jobs.list_runs()}
