#!/usr/bin/env bash
# =============================================================================
# benchmark_repeat_sessions.sh: run the live benchmark several times with the
# same floors and the same model files on both backends, and report the mean,
# spread and every session.
# =============================================================================
#
# One benchmark session runs kernel and libpcap back to back. A single session
# cannot show how much the two backends differ by chance, and calibrating each
# backend on its own gives them different floors. This runs SESSIONS sessions
# of benchmark_live.sh (default 3), applies the same floors to every backend run
# (CALIBRATE=fixed with FLOORS), alternates which backend goes first, records the
# model file hashes, and ends with scripts/summarize_backend_sessions.py.
#
# By default it runs the seven phase set plus TTL_REPEATS crowd repeats and
# leaves out the coverage sweep, the attack sweep and the path shift, which a
# full session adds. The report names those limits.
#
# Usage: bash scripts/benchmark_repeat_sessions.sh <config-file> "<floors>"
#   <floors> is the sigma floor flags, for example
#   "--rate-sigma-floor 5.2 --entropy-sigma-floor 0.3953"
# Environment (optional): SESSIONS (default 3), TTL_REPEATS (default 2),
#   FULL_PHASES=1 keeps the config's coverage, attack sweep and path shift.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${1:-}"
FLOORS="${2:-}"
SESSIONS="${SESSIONS:-3}"
TTL_REPEATS_OVERRIDE="${TTL_REPEATS:-2}"
FULL_PHASES="${FULL_PHASES:-0}"
[ -f "$CONFIG" ] || { echo "usage: $0 <config-file> \"<floors>\"" >&2; exit 2; }
[[ "$SESSIONS" =~ ^[1-9][0-9]?$ ]] || { echo "SESSIONS must be 1 to 99" >&2; exit 2; }
[[ "$TTL_REPEATS_OVERRIDE" =~ ^[0-9]{1,2}$ ]] || { echo "TTL_REPEATS must be a whole number" >&2; exit 2; }
FLOORS_RE='^--rate-sigma-floor [0-9]+(\.[0-9]+)?( --entropy-sigma-floor [0-9]+(\.[0-9]+)?)?( --rate-sigma-floor-ratio [0-9]+(\.[0-9]+)?)?( --entropy-sigma-ceiling [0-9]+(\.[0-9]+)?)?$'
[[ "$FLOORS" =~ $FLOORS_RE ]] || { echo "the floors must look like: --rate-sigma-floor 5.2 --entropy-sigma-floor 0.3953" >&2; exit 2; }

# shellcheck source=/dev/null
source "$CONFIG"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$REPO/benchmark-live-results/compare_$STAMP"
mkdir -p "$OUT"
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
{
    echo "sessions=$SESSIONS"
    echo "floors=$FLOORS"
    echo "ttl_repeats=$TTL_REPEATS_OVERRIDE"
    echo "full_phases=$FULL_PHASES"
    echo "started=$STAMP"
    ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" 'sha256sum /var/lib/flod/*.joblib 2>/dev/null; /usr/local/bin/ddos_stage1 --version 2>/dev/null'
} > "$OUT/setup.txt"

REPORTS=()
for i in $(seq 1 "$SESSIONS"); do
    if [ $((i % 2)) -eq 1 ]; then ORDER="kernel pcap"; else ORDER="pcap kernel"; fi
    CFG="$OUT/config_$i.env"
    {
        cat "$CONFIG"
        echo "CAPTURE_MODES=\"$ORDER\""
        echo "OUTPUT_DIR=\"$OUT/s$i\""
        echo "CALIBRATE=\"fixed\""
        echo "CALIBRATE_FIXED_FLAGS=\"$FLOORS\""
        echo "TTL_REPEATS=$TTL_REPEATS_OVERRIDE"
        if [ "$FULL_PHASES" != 1 ]; then
            echo "COVERAGE_SECS=0"
            echo "ATTACK_SWEEP_SECS=0"
            echo "PATH_SHIFT_SECS=0"
        fi
    } > "$CFG"
    echo "== session $i of $SESSIONS, order: $ORDER"
    bash "$REPO/scripts/benchmark_live.sh" "$CFG" > "$OUT/session_$i.log" 2>&1
    echo "session $i exit $?" | tee -a "$OUT/setup.txt"
    R=$(ls -d "$OUT/s$i"/session_*/ 2>/dev/null | tail -1)
    if [ -n "$R" ] && [ -f "${R}report.txt" ]; then
        REPORTS+=("${R}report.txt")
    else
        echo "session $i produced no report" | tee -a "$OUT/setup.txt"
    fi
done

if [ "${#REPORTS[@]}" -gt 0 ]; then
    python3 -I "$REPO/scripts/summarize_backend_sessions.py" "${REPORTS[@]}" | tee "$OUT/summary.txt"
fi
echo "END  ${#REPORTS[@]} of $SESSIONS sessions reported, results in $OUT"
REPORT_PY="${BENCHMARK_REPORT_PYTHON:-}"
if [ -z "$REPORT_PY" ]; then
    REPORT_PY=python3
    [ -x "$REPO/stage2/venv/bin/python" ] && REPORT_PY="$REPO/stage2/venv/bin/python"
fi
"$REPORT_PY" "$REPO/scripts/make_benchmark_report.py" "$OUT" \
    || echo "WARNING: the PDF report was not written (the benchmark itself finished)" >&2
