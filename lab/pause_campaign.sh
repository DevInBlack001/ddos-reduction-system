#!/bin/bash
# Requests a pause of the running run_campaign.sh. The campaign stops at the
# next session boundary: a running session always finishes first.
# Usage: ./pause_campaign.sh [--status | --cancel]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/progress.sh"

next_session() {
    local label n
    for label in normal flash_crowd ddos; do
        for n in $(seq 1 18); do
            if ! campaign_session_finished "$label" "$n"; then
                echo "$label $n"
                return 0
            fi
        done
    done
    echo "none (all run_campaign.sh sessions are done)"
}

case "${1:-}" in
    --status)
        campaign_progress_summary
        if campaign_pause_requested; then echo "Pause pending."; else echo "No pause pending."; fi
        ;;
    --cancel)
        campaign_clear_pause
        echo "Pause request cleared."
        ;;
    "")
        campaign_request_pause
        echo "Next session: $(next_session)"
        echo "The campaign will pause after the current session finishes."
        ;;
    *)
        echo "Usage: $0 [--status | --cancel]" >&2
        exit 1
        ;;
esac
