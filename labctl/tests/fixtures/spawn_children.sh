#!/usr/bin/env bash
sleep 300 &
echo $! > "$1"
wait
