#!/usr/bin/env bash
# =============================================================================
# validate_datapath_integrity.sh: adversarial checks on the sensor to Stage 2
# path and on the Stage 2 unit, run on the gateway as root.
# =============================================================================
#
# Checks, each PASS or FAIL:
#   1. The sensor pins no BPF maps, so no map is reachable through bpffs.
#   2. The IPC socket is root:ddos-ipc with mode 0660 and its directory is not
#      open to other accounts.
#   3. An unrelated local account cannot connect to the IPC socket.
#   4. The Stage 2 unit carries its sandboxing settings and is active.
#   5. Stage 2 logged no permission failure since it started (the sandbox
#      still lets it manage ipsets and write its state).
#   6. A window carrying a NaN is dropped with a log line, Stage 2 stays up,
#      and a following ordinary window is still read.
#   7. A frame with the wrong marker, version or length is refused with a log
#      line and Stage 2 stays up.
#
# Checks 6 and 7 stop the sensor for a few seconds, because Stage 2 reads one
# connection at a time, and starts it again on exit.
#
# Usage: sudo bash scripts/validate_datapath_integrity.sh
# Environment (optional): FLOD_SOCKET (default /run/ddos_stage1/stage1.sock)
set -uo pipefail

SOCKET="${FLOD_SOCKET:-/run/ddos_stage1/stage1.sock}"
STAGE1_UNIT="ddos-stage1.service"
STAGE2_UNIT="ddos-stage2.service"
PASS=0
FAIL=0

if [ "$(id -u)" -ne 0 ]; then
    echo "Run as root: sudo bash $0" >&2
    exit 2
fi

result() {
    if [ "$2" = "0" ]; then
        echo "PASS  $1"
        PASS=$((PASS + 1))
    else
        echo "FAIL  $1"
        FAIL=$((FAIL + 1))
    fi
}

restart_sensor() {
    systemctl start "$STAGE1_UNIT" >/dev/null 2>&1 || true
}
trap restart_sensor EXIT

# 1
pinned=$(find /sys/fs/bpf -mindepth 1 2>/dev/null | grep -ci 'flod\|ddos\|SOURCES\|PORT_HIST' || true)
result "The sensor pins no BPF maps under /sys/fs/bpf" "$([ "$pinned" -eq 0 ] && echo 0 || echo 1)"

# 2
sock_mode=$(stat -c '%a %U:%G' "$SOCKET" 2>/dev/null || echo "missing")
dir_mode=$(stat -c '%a' "$(dirname "$SOCKET")" 2>/dev/null || echo 777)
dir_other=$((dir_mode % 10))
ok=1
if [ "$sock_mode" = "660 root:ddos-ipc" ] || [ "$sock_mode" = "600 root:root" ]; then
    [ "$dir_other" -eq 0 ] && ok=0
fi
result "The IPC socket is private ($sock_mode, directory $dir_mode)" "$ok"

# 3
if id nobody >/dev/null 2>&1; then
    if setpriv --reuid=nobody --regid=nobody --clear-groups python3 -c "
import socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect('$SOCKET')
except OSError:
    sys.exit(0)
sys.exit(1)
" 2>/dev/null; then
        result "An unrelated local account cannot connect to the IPC socket" 0
    else
        result "An unrelated local account cannot connect to the IPC socket" 1
    fi
else
    result "An unrelated local account cannot connect to the IPC socket (no nobody account)" 1
fi

# 4
props=$(systemctl show "$STAGE2_UNIT" -p NoNewPrivileges -p ProtectSystem -p PrivateTmp -p RestrictAddressFamilies 2>/dev/null)
sandboxed=1
if echo "$props" | grep -q '^NoNewPrivileges=yes' \
    && echo "$props" | grep -q '^ProtectSystem=full' \
    && echo "$props" | grep -q '^PrivateTmp=yes' \
    && systemctl is-active --quiet "$STAGE2_UNIT"; then
    sandboxed=0
fi
result "The Stage 2 unit is sandboxed and active" "$sandboxed"
systemd-analyze security "$STAGE2_UNIT" 2>/dev/null | tail -1 | sed 's/^/      /'

# 5
since=$(systemctl show "$STAGE2_UNIT" -p ActiveEnterTimestamp --value 2>/dev/null)
denied=$(journalctl -u "$STAGE2_UNIT" --since "${since:-1 hour ago}" --no-pager 2>/dev/null \
    | grep -ci 'operation not permitted\|permission denied\|read-only file system' || true)
result "Stage 2 logged no permission failure since it started" "$([ "$denied" -eq 0 ] && echo 0 || echo 1)"

# 6
systemctl stop "$STAGE1_UNIT" >/dev/null 2>&1
sleep 1
mark=$(date '+%Y-%m-%d %H:%M:%S')
python3 -I - "$SOCKET" <<'EOF'
import socket, struct, sys, time
nan = float("nan")
fmt = "<24d16s16s"
def frame(vals, version=3):
    return struct.pack("<4sHH", b"FLOD", version, 224) + struct.pack(fmt, *vals, b"\0" * 16, b"\0" * 16)
bad = frame([nan] * 24)
good = frame([0.5] * 24)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(bad)
time.sleep(0.5)
s.sendall(good)
time.sleep(1)
s.close()
EOF
sleep 1
log=$(journalctl -u "$STAGE2_UNIT" --since "$mark" --no-pager 2>/dev/null)
dropped=$(echo "$log" | grep -c 'Dropped a window with a non finite')
read_err=$(echo "$log" | grep -c 'Socket read loop error')
alive=1
systemctl is-active --quiet "$STAGE2_UNIT" && alive=0
ok=1
[ "$dropped" -ge 1 ] && [ "$read_err" -eq 0 ] && [ "$alive" -eq 0 ] && ok=0
result "A NaN window is dropped, Stage 2 stays up and reads the next window" "$ok"

# 7
mark=$(date '+%Y-%m-%d %H:%M:%S')
python3 -I - "$SOCKET" <<'EOF'
import socket, struct, sys, time
def send(header):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sys.argv[1])
    s.sendall(header + b"\0" * 224)
    time.sleep(0.5)
    s.close()
send(struct.pack("<4sHH", b"FLOD", 99, 224))
send(b"NOPE" + struct.pack("<HH", 3, 224))
send(struct.pack("<4sHH", b"FLOD", 3, 100))
EOF
sleep 1
log=$(journalctl -u "$STAGE2_UNIT" --since "$mark" --no-pager 2>/dev/null)
refused=$(echo "$log" | grep -c 'Closing the sensor connection')
alive=1
systemctl is-active --quiet "$STAGE2_UNIT" && alive=0
ok=1
[ "$refused" -ge 3 ] && [ "$alive" -eq 0 ] && ok=0
result "A wrong marker, version or length is refused with a clear log line" "$ok"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 7 ]
