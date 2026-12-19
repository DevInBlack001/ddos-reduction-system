import hmac
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request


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

    @app.get("/api/health", dependencies=[Depends(require_token)])
    def health() -> dict:
        return {"ok": True}

    return app
