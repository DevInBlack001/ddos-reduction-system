#!/usr/bin/env bash
# verify_models.sh: checks that a downloaded model release was signed by the
# project's publishing key.
#
# Usage: scripts/verify_models.sh <DIR> <ALLOWED_SIGNERS>
#   DIR              holds SHA256SUMS and SHA256SUMS.sig
#   ALLOWED_SIGNERS  an ssh-keygen allowed signers file with the public key
#
# Verifies the signature on SHA256SUMS with ssh-keygen, then every listed file
# against its checksum. A valid signature over SHA256SUMS makes the checksums
# as trustworthy as the key. Exit 0 only when both checks pass.

set -euo pipefail


# Deployed set mode: scripts/verify_models.sh --manifest <STATE_DIR>
# Compares ddos_rf_model.joblib, ddos_gb_model.joblib and ddos_if_model.joblib
# in STATE_DIR with the entries in models.manifest.json. A missing model file
# is skipped; a missing manifest, a missing entry or a hash mismatch fails.
if [[ "${1:-}" == "--manifest" ]]; then
    [[ $# -eq 2 ]] || { sed -n '2,12p' "$0"; exit 2; }
    STATE="$2"
    MF="$STATE/models.manifest.json"
    [[ -f "$MF" && ! -L "$MF" ]] || { echo "[-] No models.manifest.json in $STATE." >&2; exit 1; }
    PY="$(command -v python3 || true)"
    [[ -n "$PY" ]] || { echo "[-] python3 is required." >&2; exit 1; }
    "$PY" -I - "$STATE" <<'EOF' || exit 1
import hashlib, json, os, sys
state = sys.argv[1]
models = json.load(open(os.path.join(state, "models.manifest.json"))).get("models", {})
bad = 0
for name in ("ddos_rf_model.joblib", "ddos_gb_model.joblib", "ddos_if_model.joblib"):
    path = os.path.join(state, name)
    if not os.path.isfile(path):
        print(f"[ ] {name}: not deployed")
        continue
    entry = models.get(name)
    if not isinstance(entry, dict) or not entry.get("sha256"):
        print(f"[-] {name}: no manifest entry"); bad += 1; continue
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    if digest != entry["sha256"]:
        print(f"[-] {name}: does not match the manifest"); bad += 1
    else:
        print(f"[+] {name}: matches the manifest")
sys.exit(1 if bad else 0)
EOF
    echo "[+] Deployed models match the manifest."
    exit 0
fi

if [[ $# -ne 2 ]]; then sed -n '2,12p' "$0"; exit 2; fi
DIR="$1"; ALLOWED="$2"
NAMESPACE="flod-models"
IDENTITY="flod-models"

KEYGEN="$(command -v ssh-keygen || true)"
[[ -n "$KEYGEN" ]] || { echo "[-] ssh-keygen is required to verify the signature." >&2; exit 1; }
[[ -f "$DIR/SHA256SUMS" && -f "$DIR/SHA256SUMS.sig" ]] ||
    { echo "[-] The release has no signed SHA256SUMS." >&2; exit 1; }
grep -qE '^[^#[:space:]].*(ssh-ed25519|sk-ssh-ed25519) ' "$ALLOWED" 2>/dev/null ||
    { echo "[-] No signing key is configured in $ALLOWED." >&2; exit 1; }

"$KEYGEN" -Y verify -f "$ALLOWED" -I "$IDENTITY" -n "$NAMESPACE" \
    -s "$DIR/SHA256SUMS.sig" < "$DIR/SHA256SUMS" >/dev/null 2>&1 ||
    { echo "[-] The signature on SHA256SUMS is not valid for the project key." >&2; exit 1; }

(cd "$DIR" && sha256sum --check --quiet SHA256SUMS) ||
    { echo "[-] Checksum mismatch." >&2; exit 1; }
echo "[+] Signature and checksums verified."
