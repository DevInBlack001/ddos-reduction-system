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
