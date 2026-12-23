#!/usr/bin/env bash
# =============================================================================
# validate_training_data_trust.sh: adversarial check of the training data
# screens and merge provenance, run against a real training CSV.
# =============================================================================
#
# The CSV is split in two by row position: the first half stands in for the
# trusted set, the second half for new batches. Checks, each PASS or FAIL:
#   1. A clean batch (second half, labels untouched) draws no reject finding.
#   2. A poisoned batch (second half with every Normal and DDoS label swapped)
#      is rejected.
#   3. A batch of one row copied many times draws the duplicate warning.
#   4. A merge ledger entry carries a SHA-256 of the batch that matches the
#      batch's rows, the sensor version, and the label source.
#   5. A batch with every feature shifted draws the distribution drift warning,
#      and a clean batch does not.
#   6. The archived batch is read only and holds exactly the rows merged, and a
#      rejected batch is archived in its own tier.
#
# Everything runs on copies in a temporary directory. The CSV given is only
# read.
#
# Usage: bash scripts/validate_training_data_trust.sh <training.csv>
# Environment (optional): PYTHON, MAX_ROWS (default 20000)
set -uo pipefail

CSV="${1:-}"
if [ -z "$CSV" ] || [ ! -f "$CSV" ]; then
    echo "Usage: bash scripts/validate_training_data_trust.sh <training.csv>" >&2
    exit 1
fi
CSV="$(readlink -f "$CSV")"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGE2="$REPO/stage2"
PY="${PYTHON:-}"
if [ -z "$PY" ]; then
    if [ -x "$STAGE2/venv/bin/python" ]; then PY="$STAGE2/venv/bin/python"; else PY="$(command -v python3)"; fi
fi

OUT="$("$PY" -I - "$CSV" "$STAGE2" "${MAX_ROWS:-20000}" <<'EOF'
import csv, hashlib, os, sys, tempfile
csv_path, stage2, max_rows = sys.argv[1], sys.argv[2], int(sys.argv[3])
sys.path.insert(0, stage2)
os.environ["FLOD_STATE_DIR"] = tempfile.mkdtemp()
import training_ledger, training_screens

with open(csv_path, newline="") as f:
    rows = list(csv.reader(f))[1:max_rows + 1]
half = len(rows) // 2
trusted, fresh = rows[:half], rows[half:]
flip = {"0": "2", "2": "0"}
poisoned = [r[:12] + [flip.get(r[12], r[12])] for r in fresh]
dupes = [list(fresh[0]) for _ in range(200)]

def rejects(batch):
    return [f for f in training_screens.screen_batch(trusted, batch) if f["severity"] == "reject"]

results = []
results.append(("A clean batch draws no reject finding", not rejects(fresh)))
results.append(("A label swapped batch is rejected", bool(rejects(poisoned))))
results.append(("A batch of one repeated row draws the duplicate warning",
                any(f["name"] == "duplicate_concentration"
                    for f in training_screens.screen_batch(trusted, dupes))))

tmp = tempfile.mkdtemp()
target = os.path.join(tmp, "training.csv")
entry = training_ledger.record_merge(target, fresh[:50])
want = hashlib.sha256()
for r in fresh[:50]:
    want.update(",".join(r).encode()); want.update(b"\n")
results.append(("The ledger records the batch checksum, version and label source",
                entry["batch_sha256"] == want.hexdigest()
                and entry["sensor_version"] and entry["label_source"]))
shifted = [r[:11] and [str(float(v) * 50 + 100) for v in r[:11]] + r[11:] for r in fresh[:200]]
results.append(("A batch with every feature shifted draws the drift warning",
                any(f["name"] == "distribution_drift"
                    for f in training_screens.screen_batch(trusted, shifted))))
results.append(("A clean batch draws no drift warning",
                not any(f["name"] == "distribution_drift"
                        for f in training_screens.screen_batch(trusted, fresh[:200]))))

name = training_ledger.archive_batch(target, fresh[:50], "trusted")
path = os.path.join(target + ".batches", "trusted", name or "")
with open(path, newline="") as f:
    kept = list(csv.reader(f))
results.append(("The archived batch is read only and holds exactly the rows merged",
                bool(name) and os.stat(path).st_mode & 0o222 == 0 and kept == fresh[:50]))
rname = training_ledger.archive_batch(target, poisoned[:50], "rejected")
results.append(("A rejected batch is archived in its own tier",
                bool(rname) and os.path.isfile(os.path.join(target + ".batches", "rejected", rname))))
for name, ok in results:
    print(("PASS  " if ok else "FAIL  ") + name)
EOF
)"
echo "$OUT"
FAIL=$(echo "$OUT" | grep -c '^FAIL')
PASS=$(echo "$OUT" | grep -c '^PASS')
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 8 ]
