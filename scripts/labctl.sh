#!/usr/bin/env bash
# Starts the lab dashboard on 127.0.0.1. Port: LABCTL_PORT (default 8765).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV="$ROOT/labctl/.venv"

if [ ! -x "$VENV/bin/python" ]; then
    python3 -m venv "$VENV"
fi
if [ ! -f "$VENV/.installed" ] || [ "$ROOT/labctl/requirements.txt" -nt "$VENV/.installed" ]; then
    "$VENV/bin/pip" install -q -r "$ROOT/labctl/requirements.txt"
    touch "$VENV/.installed"
fi

cd "$ROOT"
exec "$VENV/bin/python" -m labctl
