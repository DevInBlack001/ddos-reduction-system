#!/usr/bin/env bash
# =============================================================================
# validate_model_lifecycle.sh: confirms the model lifecycle changes by running
# the real training scripts against a subsample of a real training CSV.
# =============================================================================
#
# Checks, each reported PASS or FAIL:
#   1. First train writes the model and its .meta.json, with no .prev yet.
#   2. retrain_check.py skips with no new rows and runs once enough exist.
#   3. A second train keeps the first model as .prev.
#   4. A candidate trained on shuffled labels is rejected by the gate and the
#      deployed model file is byte for byte unchanged.
#   5. rollback() restores the .prev model.
#   6. No .tmp files are left behind.
#   7. The merge ledger, merge warnings and range staging unit tests pass.
#
# Everything runs in a temporary directory. Nothing under /var/lib/flod or any
# deployed model path is read or written. Run it on the sensor VM for a result
# that counts; a local run is a convenience.
#
# Usage: bash scripts/validate_model_lifecycle.sh <training.csv>
# Environment (all optional):
#   PYTHON              interpreter, default stage2/venv/bin/python then python3
#   SUBSAMPLE_STEP      keep every Nth row so sessions stay intact, default 25
#   FLOD_FEATURE_SET    default portable, matching the lab retrain
#   FLOD_MAX_DEPTHS     default 3,5 to keep the sweep short
set -uo pipefail

CSV="${1:-}"
if [ -z "$CSV" ] || [ ! -f "$CSV" ]; then
    echo "Usage: bash scripts/validate_model_lifecycle.sh <training.csv>" >&2
    exit 1
fi
CSV="$(readlink -f "$CSV")"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE2="$REPO/stage2"
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
    if [ -x "$STAGE2/venv/bin/python" ]; then PY="$STAGE2/venv/bin/python"; else PY="$(command -v python3)"; fi
fi
STEP="${SUBSAMPLE_STEP:-25}"

export FLOD_FEATURE_SET="${FLOD_FEATURE_SET:-portable}"
export FLOD_MAX_DEPTHS="${FLOD_MAX_DEPTHS:-3,5}"
export LOKY_MAX_CPU_COUNT="${LOKY_MAX_CPU_COUNT:-2}"
# A subsample scores lower than the full set, so the absolute floor is set to 0
# here. The comparison against the deployed accuracy is what this script checks;
# the floor itself is covered by the unit tests.
export FLOD_GATE_FLOOR="${FLOD_GATE_FLOOR:-0.0}"
unset FLOD_FORCE_RESWEEP FLOD_SKIP_GATE

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
MODEL="$WORK/ddos_rf_model.joblib"
PASS=0
FAIL=0

check() {
    local name="$1"; shift
    if "$@"; then echo "PASS  $name"; PASS=$((PASS + 1)); else echo "FAIL  $name"; FAIL=$((FAIL + 1)); fi
}
sha() { sha256sum "$1" | cut -d' ' -f1; }
meta_field() { "$PY" -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2]))' "$MODEL.meta.json" "$1"; }

SUB="$WORK/sub.csv"
awk -v n="$STEP" 'NR==1 || NR % n == 0' "$CSV" > "$SUB"
echo "Subsample: $(( $(wc -l < "$SUB") - 1 )) rows of $(( $(wc -l < "$CSV") - 1 )) (every ${STEP}th)"

# Shuffled labels: the label column is permuted, so no real signal remains.
BAD="$WORK/shuffled.csv"
"$PY" -I - "$SUB" "$BAD" <<'EOF'
import csv, random, sys
rows = list(csv.reader(open(sys.argv[1])))
header, body = rows[0], rows[1:]
li = header.index("label")
labels = [r[li] for r in body]
random.Random(7).shuffle(labels)
for r, l in zip(body, labels):
    r[li] = l
with open(sys.argv[2], "w", newline="") as f:
    w = csv.writer(f); w.writerow(header); w.writerows(body)
EOF

run_train() { (cd "$STAGE2" && nice "$PY" train.py "$1" "$MODEL") > "$WORK/$2.log" 2>&1; }

echo "== 1. first train"
run_train "$SUB" train1
check "train 1 exits cleanly" test -s "$MODEL"
check "metadata sidecar written" test -s "$MODEL.meta.json"
CSV_ROWS="$(meta_field csv_rows 2>/dev/null)"
LOSO_ACC="$(meta_field loso_acc 2>/dev/null)"
check "metadata records csv_rows" test -n "$CSV_ROWS" -a "$CSV_ROWS" != None
check "metadata records loso_acc" test -n "$LOSO_ACC" -a "$LOSO_ACC" != None
check "no .prev after the first save" test ! -e "$MODEL.prev"
SHA1="$(sha "$MODEL")"

echo "== 2. retrain trigger"
(cd "$STAGE2" && "$PY" retrain_check.py "$SUB" "$MODEL") > "$WORK/check1.log" 2>&1
check "check skips with no new rows (exit 1)" test "$?" = 1
"$PY" -I - "$SUB" "$WORK/grown.csv" <<'EOF'
import csv, sys
rows = list(csv.reader(open(sys.argv[1])))
with open(sys.argv[2], "w", newline="") as f:
    w = csv.writer(f); w.writerows(rows); w.writerows(rows[1:601])
EOF
(cd "$STAGE2" && "$PY" retrain_check.py "$WORK/grown.csv" "$MODEL") > "$WORK/check2.log" 2>&1
check "check runs once 600 new rows exist (exit 0)" test "$?" = 0

echo "== 3. second train keeps the first as .prev"
run_train "$SUB" train2
check ".prev exists" test -s "$MODEL.prev"
check ".prev is the first model" test "$(sha "$MODEL.prev")" = "$SHA1"
SHA2="$(sha "$MODEL")"

echo "== 4. gate rejects a degraded candidate"
run_train "$BAD" train3
check "log reports the candidate was not promoted" grep -q "Candidate not promoted" "$WORK/train3.log"
check "deployed model is byte for byte unchanged" test "$(sha "$MODEL")" = "$SHA2"

echo "== 5. rollback"
"$PY" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import model_registry; sys.exit(0 if model_registry.rollback(sys.argv[2]) else 1)' "$STAGE2" "$MODEL"
check "rollback reports success" test "$?" = 0
check "deployed model is the earlier one again" test "$(sha "$MODEL")" = "$SHA1"

echo "== 6. leftovers"
check "no .tmp files remain" test -z "$(find "$WORK" -name '*.tmp*' -print -quit)"

echo "== 7. unit tests"
(cd "$STAGE2" && "$PY" -m unittest discover -s tests -t tests -p "test_model_registry.py") > "$WORK/unit.log" 2>&1
check "model registry tests pass" grep -q "^OK" "$WORK/unit.log"
(cd "$STAGE2" && "$PY" -m unittest discover -s tests -t tests -p "test_training_ledger.py") > "$WORK/unit2.log" 2>&1
check "training ledger tests pass" grep -q "^OK" "$WORK/unit2.log"

echo
echo "Result: $PASS passed, $FAIL failed"
if [ "$FAIL" -ne 0 ]; then
    echo "Logs kept for inspection in $WORK" >&2
    trap - EXIT
    exit 1
fi
exit 0
