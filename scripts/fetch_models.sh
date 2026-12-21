#!/usr/bin/env bash
# fetch_models.sh: installs the published portable starting models.
#
# Downloads the newest GitHub release tagged models-* (see publish_models.sh),
# checks every file against the release's SHA256SUMS, checks that each model
# was trained with the portable feature set, and installs the three models and
# their metadata into the Stage 2 state directory as root. Existing models are
# never replaced unless --force is given. Needs curl, python3 and sha256sum.
#
# Options:
#   --state-dir <DIR>   Where the models go (default /var/lib/flod)
#   --repo <OWNER/NAME> GitHub repository (default DevInBlack001/ddos-reduction-system)
#   --tag <TAG>         A specific models-* release (default: the newest)
#   --force             Replace models that already exist
#
# Exit status: 0 installed or already present, 1 nothing installed.

set -euo pipefail

STATE_DIR="${FLOD_STATE_DIR:-/var/lib/flod}"
REPO="DevInBlack001/ddos-reduction-system"
TAG=""
FORCE=0
MODELS=(ddos_rf_model.joblib ddos_if_model.joblib ddos_gb_model.joblib)

while [[ $# -gt 0 ]]; do
    case "$1" in
        --state-dir) STATE_DIR="$2"; shift 2 ;;
        --repo)      REPO="$2"; shift 2 ;;
        --tag)       TAG="$2"; shift 2 ;;
        --force)     FORCE=1; shift ;;
        -h|--help)   sed -n '2,17p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
done

if [[ ! "$REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
    echo "[-] Invalid repository: $REPO" >&2; exit 1
fi
if [[ -n "$TAG" && ! "$TAG" =~ ^models-[A-Za-z0-9._-]+$ ]]; then
    echo "[-] The tag must look like models-1.14.0, got: $TAG" >&2; exit 1
fi

present=0
for m in "${MODELS[@]}"; do [[ -f "$STATE_DIR/$m" ]] && present=$((present + 1)); done
if [[ $present -gt 0 && $FORCE -eq 0 ]]; then
    echo "[+] $present of ${#MODELS[@]} models already in $STATE_DIR, leaving them (use --force to replace)."
    exit 0
fi

for tool in curl python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "[-] $tool is required." >&2; exit 1; }
done

if [[ -z "$TAG" ]]; then
    TAG="$(curl -fsSL --proto '=https' --retry 3 --retry-all-errors --max-time 60 "https://api.github.com/repos/$REPO/releases?per_page=50" |
        python3 -I -c '
import json, re, sys
for r in json.load(sys.stdin):
    tag = r.get("tag_name", "")
    if re.fullmatch(r"models-[A-Za-z0-9._-]+", tag) and not r.get("draft") and not r.get("prerelease"):
        print(tag)
        break
')" || TAG=""
    if [[ -z "$TAG" ]]; then
        echo "[-] No models-* release found for $REPO (or GitHub is unreachable)." >&2; exit 1
    fi
fi
echo "[+] Fetching the portable models from release $TAG of $REPO."

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BASE="https://github.com/$REPO/releases/download/$TAG"
for f in SHA256SUMS "${MODELS[@]}" $(printf '%s.meta.json ' "${MODELS[@]}"); do
    curl -fsSL --proto '=https' --retry 3 --retry-all-errors --max-time 300 -o "$WORK/$f" "$BASE/$f" || { echo "[-] Could not download $f." >&2; exit 1; }
done

for f in "${MODELS[@]}" $(printf '%s.meta.json ' "${MODELS[@]}"); do
    grep -qE "^[0-9a-f]{64}  $f\$" "$WORK/SHA256SUMS" ||
        { echo "[-] $f is not listed in SHA256SUMS, nothing installed." >&2; exit 1; }
done
(cd "$WORK" && sha256sum --check --quiet SHA256SUMS) || { echo "[-] Checksum mismatch, nothing installed." >&2; exit 1; }

for m in "${MODELS[@]}"; do
    python3 -I -c '
import json, sys
meta = json.load(open(sys.argv[1]))
if meta.get("feature_set") != "portable":
    sys.exit("[-] " + sys.argv[1] + " was not trained with the portable feature set.")
' "$WORK/$m.meta.json"
done

install -d -o root -g root -m 700 "$STATE_DIR"
for m in "${MODELS[@]}"; do
    install -o root -g root -m 644 "$WORK/$m" "$STATE_DIR/$m"
    install -o root -g root -m 644 "$WORK/$m.meta.json" "$STATE_DIR/$m.meta.json"
    echo "[+] Installed $STATE_DIR/$m"
done
echo "[+] Done. These models were trained in a simulated lab. The retrain timer and calibration adapt them to this network."
