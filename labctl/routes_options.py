from fastapi import Depends, FastAPI, HTTPException

from labctl.options import PROVIDERS, load_options


def add_options_routes(app: FastAPI) -> None:
    dep = [Depends(app.state.require_token)]

    @app.get("/api/options/{name}", dependencies=dep)
    def options(name: str) -> dict:
        if name not in PROVIDERS:
            raise HTTPException(404, "unknown option list")
        return {"options": load_options(name, app.state.repo_root)}
