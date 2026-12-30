import hmac
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request

from labctl.manifest import load
from labctl.routes_jobs import add_job_routes
from labctl.routes_options import add_options_routes
from labctl.routes_results import add_results_routes
from labctl.routes_setup import add_setup_routes
from labctl.routes_static import add_static_routes
from labctl.routes_vms import add_vm_routes


def create_app(token: str, repo_root: Path, runs_dir: Path) -> FastAPI:
    app = FastAPI(title="labctl", docs_url=None, redoc_url=None, openapi_url=None)
    app.state.token = token
    app.state.repo_root = repo_root
    app.state.runs_dir = runs_dir

    def require_token(request: Request) -> None:
        given = request.headers.get("X-Labctl-Token") or request.query_params.get("token", "")
        if not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(status_code=401, detail="missing or wrong token")

    app.state.require_token = require_token

    manifest_path = repo_root / "labctl" / "manifest.yaml"
    app.state.entries = load(manifest_path) if manifest_path.is_file() else []

    @app.get("/api/health", dependencies=[Depends(require_token)])
    def health() -> dict:
        return {"ok": True}

    @app.get("/api/scripts", dependencies=[Depends(require_token)])
    def scripts() -> dict:
        return {"entries": [e.public() for e in app.state.entries if not e.hidden]}

    add_job_routes(app)
    add_options_routes(app)
    add_vm_routes(app)
    add_setup_routes(app)
    add_results_routes(app)
    add_static_routes(app)
    return app
