# Campaign progress tracking for pause and resume. No dependency on lab.conf
# or SSH. State lives in CAMPAIGN_STATE_DIR (default: lab/.campaign):
#   done   one "LABEL N" line per finished session
#   pause  flag file, present while a pause is requested

CAMPAIGN_STATE_DIR="${CAMPAIGN_STATE_DIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.campaign}"

campaign_session_done() {
    mkdir -p "$CAMPAIGN_STATE_DIR"
    echo "$1 $2" >> "$CAMPAIGN_STATE_DIR/done"
}

campaign_session_finished() {
    [[ -f "$CAMPAIGN_STATE_DIR/done" ]] && grep -qxF "$1 $2" "$CAMPAIGN_STATE_DIR/done"
}

campaign_pause_requested() { [[ -e "$CAMPAIGN_STATE_DIR/pause" ]]; }

campaign_request_pause() {
    mkdir -p "$CAMPAIGN_STATE_DIR"
    : > "$CAMPAIGN_STATE_DIR/pause"
}

campaign_clear_pause() { rm -f "$CAMPAIGN_STATE_DIR/pause"; }

campaign_reset_progress() {
    mkdir -p "$CAMPAIGN_STATE_DIR"
    : > "$CAMPAIGN_STATE_DIR/done"
}

campaign_progress_summary() {
    local file="$CAMPAIGN_STATE_DIR/done"
    if [[ ! -s "$file" ]]; then
        echo "No sessions recorded as done."
        return 0
    fi
    echo "Sessions done: $(wc -l < "$file")"
    awk '{c[$1]++; last[$1]=$2} END {for (l in c) printf "  %s: %d done, last %s\n", l, c[l], last[l]}' "$file" | sort
}
