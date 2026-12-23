import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel

from labctl.vms.libvirt import discover
from labctl.config import LabConfError, VmSpec, parse_lab_conf, vm_specs
from labctl.vms import driver_for
from labctl.vms.base import ALL_ACTIONS


class ActionRequest(BaseModel):
    snapshot: str = ""


def conf_path(repo_root: Path) -> Path:
    return Path(os.environ.get("LABCTL_LAB_CONF") or repo_root / "lab" / "lab.conf")


def load_specs(repo_root: Path) -> tuple[list[VmSpec], str]:
    path = conf_path(repo_root)
    if not path.is_file():
        return [], f"{path} does not exist yet; create it from lab/lab.conf.example"
    try:
        values = parse_lab_conf(path)
    except LabConfError as exc:
        return [], str(exc)
    specs = vm_specs(values)
    if not specs:
        specs = [VmSpec(name=n, driver="libvirt", vm_name=n, host=values.get(f"{n.upper()}_HOST", ""), key="") for n in discover()]
    return specs, ""


def add_vm_routes(app: FastAPI) -> None:
    dep = [Depends(app.state.require_token)]

    def describe(spec: VmSpec) -> dict:
        driver = driver_for(spec)
        result = driver.status()
        return {
            "name": spec.name,
            "driver": spec.driver,
            "vm_name": spec.vm_name,
            "state": result.state,
            "message": result.message,
            "capabilities": sorted(driver.capabilities()),
        }

    @app.get("/api/vms", dependencies=dep)
    def list_vms() -> dict:
        specs, note = load_specs(app.state.repo_root)
        with ThreadPoolExecutor(max_workers=max(1, len(specs))) as pool:
            vms = list(pool.map(describe, specs))
        return {"vms": vms, "note": note}

    @app.post("/api/vms/{name}/{action}", dependencies=dep)
    def vm_action(name: str, action: str, req: ActionRequest | None = None) -> dict:
        specs, _ = load_specs(app.state.repo_root)
        spec = next((s for s in specs if s.name == name), None)
        if spec is None:
            raise HTTPException(404, "unknown VM")
        if action not in ALL_ACTIONS:
            raise HTTPException(400, f"unknown action '{action}'")
        if spec.error:
            raise HTTPException(400, spec.error)
        driver = driver_for(spec)
        if action not in driver.capabilities():
            raise HTTPException(400, f"'{action}' is not supported for this VM")
        snap = (req.snapshot if req else "")
        fn = getattr(driver, action)
        result = fn(snap) if action in ("snapshot", "restore") else fn()
        return asdict(result)
