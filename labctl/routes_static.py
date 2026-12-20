from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import HTMLResponse, Response

STATIC = Path(__file__).parent / "static"
FILES = {"app.js": "text/javascript", "style.css": "text/css"}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff"}


def add_static_routes(app: FastAPI) -> None:
    dep = [Depends(app.state.require_token)]

    @app.get("/", dependencies=dep, response_class=HTMLResponse)
    def index() -> HTMLResponse:
        html = (STATIC / "index.html").read_text().replace("__TOKEN__", app.state.token)
        return HTMLResponse(html, headers={**HEADERS, "Content-Security-Policy": CSP})

    @app.get("/favicon.ico")
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/static/{name}", dependencies=dep)
    def static_file(name: str) -> Response:
        if name not in FILES:
            raise HTTPException(404, "unknown file")
        return Response((STATIC / name).read_bytes(), media_type=FILES[name], headers=HEADERS)
