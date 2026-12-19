import os
import secrets
from pathlib import Path

import uvicorn

from labctl.app import create_app

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    token = secrets.token_urlsafe(24)
    port = int(os.environ.get("LABCTL_PORT", "8765"))
    runs_dir = Path(os.environ.get("LABCTL_RUNS_DIR") or ROOT / "runs")
    app = create_app(token=token, repo_root=ROOT, runs_dir=runs_dir)
    print(f"labctl: http://127.0.0.1:{port}/?token={token}", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
