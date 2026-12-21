#!/usr/bin/env bash
# publish_models.sh: attaches the three trained models to a GitHub release so a
# fresh install can start from them (see fetch_models.sh).
#
# Usage: scripts/publish_models.sh <MODEL_DIR> <TAG>
#   MODEL_DIR  directory holding ddos_rf_model.joblib, ddos_if_model.joblib and
#              ddos_gb_model.joblib with their .meta.json files
#   TAG        release tag, models-<version>, for example models-1.14.0
#
# Refuses a model that was not trained with the portable feature set. Signs
# SHA256SUMS with the key in FLOD_SIGNING_KEY (an ssh ed25519 private key whose
# public half is in scripts/models_allowed_signers). Needs gh logged in with
# permission to create releases. Run it only for models you trained and checked
# yourself: users download and load them.

set -euo pipefail

if [[ $# -ne 2 ]]; then sed -n '2,15p' "$0"; exit 1; fi
DIR="$1"; TAG="$2"
MODELS=(ddos_rf_model.joblib ddos_if_model.joblib ddos_gb_model.joblib)

if [[ ! "$TAG" =~ ^models-[A-Za-z0-9._-]+$ ]]; then
    echo "[-] The tag must look like models-1.14.0, got: $TAG" >&2; exit 1
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
for m in "${MODELS[@]}"; do
    for f in "$m" "$m.meta.json"; do
        [[ -f "$DIR/$f" ]] || { echo "[-] Missing $DIR/$f" >&2; exit 1; }
        cp "$DIR/$f" "$STAGE/$f"
    done
    python3 -I -c '
import json, sys
meta = json.load(open(sys.argv[1]))
if meta.get("feature_set") != "portable":
    sys.exit("[-] " + sys.argv[1] + " was not trained with the portable feature set.")
' "$STAGE/$m.meta.json"
done
(cd "$STAGE" && sha256sum "${MODELS[@]}" $(printf '%s.meta.json ' "${MODELS[@]}") > SHA256SUMS)

# Sign SHA256SUMS with the project key so fetch_models.sh can verify it
# against scripts/models_allowed_signers.
KEY="${FLOD_SIGNING_KEY:-}"
[[ -n "$KEY" && -f "$KEY" ]] || { echo "[-] Set FLOD_SIGNING_KEY to the private key file that signs model releases." >&2; exit 1; }
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ssh-keygen -Y sign -f "$KEY" -n flod-models "$STAGE/SHA256SUMS" >/dev/null
bash "$SCRIPT_DIR/verify_models.sh" "$STAGE" "$SCRIPT_DIR/models_allowed_signers" ||
    { echo "[-] The signature does not verify against scripts/models_allowed_signers, so users could not install this release." >&2; exit 1; }

NOTES="Portable starting models for a fresh install. Trained on the lab training set in the simulated lab environment with FLOD_FEATURE_SET=portable. scripts/fetch_models.sh downloads and verifies them; the retrain timer and calibration then adapt them to the new network. Verify the files with SHA256SUMS."
if gh release view "$TAG" >/dev/null 2>&1; then
    gh release upload "$TAG" "$STAGE"/* --clobber
else
    gh release create "$TAG" "$STAGE"/* --latest=false --title "Portable models $TAG" --notes "$NOTES"
fi
echo "[+] Published $TAG with $(ls "$STAGE" | wc -l) assets."
