#!/bin/sh
# Response program for the victim's HTTP fixture, run per-connection by
# busybox nc's -e. See setup_fixtures in common.sh for why.
printf "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
