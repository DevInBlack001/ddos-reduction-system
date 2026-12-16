#!/bin/sh
# benchmark_client_probe.sh: measures what a user of a victim service sees,
# for scripts/benchmark_live.sh. It requests each URL in turn, forever, and
# logs one row per request: whether it succeeded, how long the TCP connect,
# the first byte and the whole transfer took, how many bytes arrived and at
# what speed.
#
# Runs on a client host behind or beside the gateway, copied there and started
# and stopped by benchmark_live.sh over SSH. Plain POSIX sh with curl, busybox
# compatible. A failed request is a row too (http_code 000, curl_rc not 0), so
# availability is measured and not only latency.
#
# Each row: epoch,url_index,curl_rc,http_code,connect_s,ttfb_s,total_s,bytes,speed_bps
#
# Usage:
#   benchmark_client_probe.sh <interval-secs> <timeout-secs> <output-csv> <url> [url...]
set -u

INTERVAL="${1:?interval seconds required}"
TIMEOUT="${2:?timeout seconds required}"
OUT="${3:?output csv path required}"
shift 3
[ $# -ge 1 ] || { echo "at least one url required" >&2; exit 1; }

case "$INTERVAL" in *[!0-9.]*|'') echo "invalid interval: $INTERVAL" >&2; exit 1 ;; esac
case "$TIMEOUT" in *[!0-9.]*|'') echo "invalid timeout: $TIMEOUT" >&2; exit 1 ;; esac
for u in "$@"; do
    case "$u" in
        http://*|https://*) ;;
        *) echo "invalid url: $u" >&2; exit 1 ;;
    esac
    case "$u" in *[!A-Za-z0-9:/._?=\&%-]*) echo "invalid url: $u" >&2; exit 1 ;; esac
done

echo "epoch,url_index,curl_rc,http_code,connect_s,ttfb_s,total_s,bytes,speed_bps" > "$OUT"
while true; do
    idx=0
    for url in "$@"; do
        now=$(date +%s)
        res=$(curl -s -o /dev/null -m "$TIMEOUT" -w '%{http_code},%{time_connect},%{time_starttransfer},%{time_total},%{size_download},%{speed_download}' "$url" 2>/dev/null)
        rc=$?
        [ -n "$res" ] || res="000,,,,,"
        echo "$now,$idx,$rc,$res" >> "$OUT"
        idx=$((idx + 1))
    done
    sleep "$INTERVAL"
done
