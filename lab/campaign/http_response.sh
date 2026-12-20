#!/bin/sh
# Response program for the victim's HTTP fixture, run per-connection by
# busybox nc's -e. See setup_fixtures in common.sh for why.
# It reads the request headers before answering, so closing the connection
# never resets it with unread request data.
while IFS= read -r line; do
    [ "$line" = "$(printf '\r')" ] && break
    [ -z "$line" ] && break
done
printf "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
