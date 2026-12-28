#!/bin/bash
# Resumes a paused run_campaign.sh: clears the pause flag and runs the
# campaign with CAMPAIGN_RESUME=1, so finished sessions are skipped and the
# remote training CSV is kept.
# Usage: ./resume_campaign.sh [path/to/lab.conf] [csv_out]
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/campaign/progress.sh"

campaign_clear_pause
CAMPAIGN_RESUME=1 exec "$SCRIPT_DIR/run_campaign.sh" "$@"
