#!/usr/bin/env bash
# =============================================================================
# validate_parser_hardening.sh: send malformed and unusual IPv4 packets through
# the gateway and read which source ports the kernel backend recorded.
# =============================================================================
#
# The attacker VM sends a handful of packets per case to the protected host,
# each with its own source port. While it sends, the gateway's PORT_HIST map is
# polled with bpftool (the sensor empties it every few hundred milliseconds),
# and the ports seen for that host are compared with what the parser must do.
#
# Checks, each PASS or FAIL:
#   1. A plain TCP packet records its source port.
#   2. A packet with IPv4 options records the real source port, not bytes
#      shifted by the options.
#   3. A first fragment records no port (no transport header is read).
#   4. A non first fragment whose body looks like a TCP header records no port.
#   5. A header length below the minimum records no port from the bytes around it.
#
# Needs the kernel capture backend running on the gateway, bpftool on the
# gateway, and python3 on the attacker VM. IPv6 extension headers are not sent
# (the lab networks carry IPv4 only).
#
# Usage: bash scripts/validate_parser_hardening.sh
# Environment (optional): GATEWAY_HOST, GATEWAY_SSH_KEY, ATTACK_HOST,
#   ATTACK_SSH_KEY, VICTIM_IP
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
GATEWAY_SSH_KEY="${GATEWAY_SSH_KEY:-$REPO/.lab-ssh/192.168.15.3}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
ATTACK_SSH_KEY="${ATTACK_SSH_KEY:-$REPO/.lab-ssh/192.168.15.104}"
VICTIM_IP="${VICTIM_IP:-10.0.0.20}"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=8)
gw() { ssh -i "$GATEWAY_SSH_KEY" "${SSH_OPTS[@]}" "$GATEWAY_HOST" "$@"; }
atk() { ssh -i "$ATTACK_SSH_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }

PASS=0
FAIL=0
result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

gw 'command -v bpftool >/dev/null' || { echo "bpftool is missing on the gateway" >&2; exit 2; }
SRC_IP="$(atk "ip route get $VICTIM_IP 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1")"
[ -n "$SRC_IP" ] || { echo "could not find the attacker's source address" >&2; exit 2; }

POLLER=$(cat <<'EOF'
import json, subprocess, sys, time
victim = bytes(int(x) for x in sys.argv[1].split("."))
end = time.time() + float(sys.argv[2])
seen = set()
while time.time() < end:
    out = subprocess.run(["bpftool", "map", "dump", "name", "PORT_HIST", "-j"],
                         capture_output=True, text=True).stdout
    try:
        entries = json.loads(out)
    except ValueError:
        entries = []
    for e in entries:
        key = bytes(int(b, 16) for b in e.get("key", []))
        if len(key) >= 18 and key[12:16] == victim:
            seen.add(key[16] | (key[17] << 8))
    time.sleep(0.03)
print(json.dumps(sorted(seen)))
EOF
)

SENDER=$(cat <<'EOF'
import socket, struct, sys, time
src, dst = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)

def tcp(sport):
    return struct.pack("!HHIIBBHHH", sport, 8080, 1, 0, 5 << 4, 0x02, 8192, 0, 0)

def ip(vihl, frag, payload, opts=b""):
    total = 20 + len(opts) + len(payload)
    head = struct.pack("!BBHHHBBH4s4s", vihl, 0, total, 0x1234, frag, 64, 6, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))
    return head + opts + payload

cases = [
    ip(0x45, 0x0000, tcp(41001)),
    ip(0x46, 0x0000, tcp(41002), opts=b"\x01\x01\x01\x01"),
    ip(0x45, 0x2000, tcp(41003)),
    ip(0x45, 0x0001, tcp(41004)),
    ip(0x44, 0x0000, tcp(41005)),
]
for _ in range(40):
    for pkt in cases:
        try:
            s.sendto(pkt, (dst, 0))
        except OSError:
            pass
    time.sleep(0.05)
EOF
)

gw "python3 -I - $VICTIM_IP 6" <<<"$POLLER" > /tmp/flod_parser_ports.$$ &
POLL_PID=$!
sleep 1
atk "python3 -I - $SRC_IP $VICTIM_IP" <<<"$SENDER" >/dev/null 2>&1
wait "$POLL_PID"
PORTS="$(cat /tmp/flod_parser_ports.$$)"
rm -f /tmp/flod_parser_ports.$$
echo "ports seen for $VICTIM_IP: $PORTS"

has() { python3 -I -c "import json,sys; sys.exit(0 if $1 in json.loads(sys.argv[1]) else 1)" "$PORTS"; }

has 41001; result "A plain TCP packet records its source port" "$?"
has 41002; ok=$?
has 257 && ok=1
result "A packet with IPv4 options records the real source port, not shifted bytes" "$ok"
has 41003 && ok=1 || ok=0
result "A first fragment records no port" "$ok"
has 41004 && ok=1 || ok=0
result "A non first fragment records no port" "$ok"
ok=0
has 41005 && ok=1
has 2560 && ok=1
result "A header length below the minimum records no port from nearby bytes" "$ok"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] && [ "$PASS" -eq 5 ]
