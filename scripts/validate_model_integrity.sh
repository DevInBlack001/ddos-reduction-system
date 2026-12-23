#!/usr/bin/env bash
# =============================================================================
# validate_model_integrity.sh: adversarial check that Stage 2 refuses a model
# whose bytes changed after it was saved.
# =============================================================================
#
# Checks, each PASS or FAIL:
#   1. A promoted model loads, and its metadata records a SHA-256.
#   2. The same file with one byte flipped is refused with a checksum error.
#   3. After rollback the restored model loads and the checksum follows it.
#   4. A model with no recorded checksum still loads (older models).
#   5. A model whose metadata is replaced by a symlink is treated as unverified,
#      not followed.
#
# Everything runs in a temporary directory. Nothing under /var/lib/flod is
# read or written.
#
# Usage: bash scripts/validate_model_integrity.sh
# Environment (optional): PYTHON
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE2="$REPO/stage2"
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
    if [ -x "$STAGE2/venv/bin/python" ]; then PY="$STAGE2/venv/bin/python"; else PY="$(command -v python3)"; fi
fi

OUT="$("$PY" -I - "$STAGE2" <<'EOF' 2>/dev/null
import os, shutil, sys, tempfile
sys.path.insert(0, sys.argv[1])
import model_registry, storage

d = tempfile.mkdtemp()
os.chmod(d, 0o755)
path = os.path.join(d, "m.joblib")
results = []

model_registry.promote_model({"v": 1}, path)
os.chmod(path, 0o644)
loaded = storage.load_trusted_model(path)
results.append(("A promoted model loads and its metadata records a SHA-256",
                loaded == {"v": 1} and len(model_registry.read_meta(path)["sha256"]) == 64))

with open(path, "rb") as f:
    data = bytearray(f.read())
data[len(data) // 2] ^= 0xFF
good = bytes(data)
bad_path = path
with open(bad_path, "wb") as f:
    f.write(good)
os.chmod(bad_path, 0o644)
try:
    storage.load_trusted_model(path)
    refused = False
except storage.ModelIntegrityError:
    refused = True
except Exception:
    refused = False
results.append(("A model with one flipped byte is refused with a checksum error", refused))

model_registry.promote_model({"v": 1}, path)
model_registry.promote_model({"v": 2}, path)
os.chmod(path, 0o644)
model_registry.rollback(path)
os.chmod(path, 0o644)
results.append(("After rollback the restored model loads and the checksum follows it",
                storage.load_trusted_model(path) == {"v": 1}))

os.remove(model_registry.meta_path_for(path))
results.append(("A model with no recorded checksum still loads",
                storage.load_trusted_model(path) == {"v": 1}))

target = os.path.join(d, "elsewhere.json")
with open(target, "w") as f:
    f.write('{"sha256": "' + "0" * 64 + '"}')
os.symlink(target, model_registry.meta_path_for(path))
results.append(("A symlinked metadata file is not followed",
                storage.load_trusted_model(path) == {"v": 1}))
shutil.rmtree(d, ignore_errors=True)

for name, ok in results:
    print(("PASS  " if ok else "FAIL  ") + name)
EOF
)"
echo "$OUT"
FAIL=$(echo "$OUT" | grep -c '^FAIL')
PASS=$(echo "$OUT" | grep -c '^PASS')
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 5 ]
