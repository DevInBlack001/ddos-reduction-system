from dataclasses import asdict

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from labctl import setup
from labctl.config import parse_lab_conf
from labctl.routes_vms import conf_path, load_specs


class ConfBody(BaseModel):
    values: dict[str, str]


def add_setup_routes(app: FastAPI) -> None:
    dep = [Depends(app.state.require_token)]

    def tools_section() -> dict:
        return {"tools": [asdict(t) for t in setup.tool_report()]}

    def conf_section() -> dict:
        path = conf_path(app.state.repo_root)
        if not path.is_file():
            return {"conf": {"path": str(path), "exists": False, "values": {}, "errors": []}}
        values = parse_lab_conf(path)
        errors = [{"key": e.key, "message": e.message} for e in setup.validate_conf(values)]
        return {"conf": {"path": str(path), "exists": True, "values": values, "errors": errors}}

    @app.get("/api/setup", dependencies=dep)
    def get_setup() -> dict:
        body: dict = {}
        for name, section in (("tools", tools_section), ("conf", conf_section)):
            try:
                body.update(section())
            except Exception as exc:
                body[name] = {"error": str(exc)[:300]}
        return body

    @app.put("/api/setup/conf", dependencies=dep)
    def put_conf(body: ConfBody) -> dict:
        errors = setup.validate_conf(body.values)
        if errors:
            raise HTTPException(400, [{"key": e.key, "message": e.message} for e in errors])
        try:
            setup.write_conf(conf_path(app.state.repo_root), body.values)
        except setup.ConfError as exc:
            raise HTTPException(400, [{"key": exc.key, "message": exc.message}]) from exc
        except OSError as exc:
            raise HTTPException(500, f"could not write lab.conf: {exc}") from exc
        return {"ok": True}

    @app.post("/api/setup/check/{vm}", dependencies=dep)
    def check(vm: str) -> dict:
        specs, _ = load_specs(app.state.repo_root)
        spec = next((s for s in specs if s.name == vm), None)
        if spec is None:
            raise HTTPException(404, "unknown VM")
        return asdict(setup.check_host(spec))
