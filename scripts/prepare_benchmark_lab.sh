#!/usr/bin/env bash
# =============================================================================
# prepare_benchmark_lab.sh: install the boot service that keeps the lab's alias
# addresses and listeners in place, and check the lab is ready for
# scripts/benchmark_live.sh.
# =============================================================================
#
# Address aliases (ip addr add) and the victim's listeners do not survive a VM
# restart. This script installs lab/vm/flod-lab-aliases as an OpenRC service
# (enabled at boot) on the victim, crowd and attacker VMs, so a restart brings
# them back by itself, then starts it now and checks the result:
#   1. Adds the second victim's destinations (VICTIM2_ADDRS) to the target list
#      (address:port per line) on the attacker and crowd hosts when missing,
#      then reads the list from the attacker host.
#   2. Victim: the service adds each target address in its own network as a /32
#      alias and listens on each of those target ports with
#      lab/campaign/http_response.sh. The second victim does the same for
#      VICTIM2_ADDRS on VICTIM2_PORT.
#   3. Crowd and attacker: the service adds every address in /root/source.txt
#      that sits in the host's own subnet as a /32 alias.
#   4. Prints PASS or FAIL for each alias count and each target.
#
# Safe to run again: it replaces the service files and restarts the service.
#
# Usage: bash scripts/prepare_benchmark_lab.sh
# Environment (optional): GATEWAY_HOST, VICTIM_HOST, CROWD_HOST, ATTACK_HOST,
#   KEY_DIR (holds one private key per address, default <repo>/.lab-ssh)
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
KEY_DIR="${KEY_DIR:-$REPO/.lab-ssh}"
GATEWAY_HOST="${GATEWAY_HOST:-root@192.168.15.3}"
VICTIM_HOST="${VICTIM_HOST:-root@10.0.0.20}"
CROWD_HOST="${CROWD_HOST:-root@192.168.15.250}"
ATTACK_HOST="${ATTACK_HOST:-root@192.168.15.104}"
CROWD_KEY="${CROWD_KEY:-$KEY_DIR/192.168.15.10}"
ATTACK_KEY="${ATTACK_KEY:-$KEY_DIR/192.168.15.104}"
VICTIM_KEY="${VICTIM_KEY:-$KEY_DIR/10.0.0.20}"
VICTIM2_HOST="${VICTIM2_HOST:-root@192.168.17.20}"
VICTIM2_PORT="${VICTIM2_PORT:-8080}"
VICTIM2_ADDRS="${VICTIM2_ADDRS:-192.168.17.21 192.168.17.22 192.168.17.23 192.168.17.24}"
LAB4_ROUTE="192.168.17.0/24|192.168.15.3"
GATEWAY_KEY="${GATEWAY_KEY:-$KEY_DIR/192.168.15.3}"
RESPONDER="$REPO/lab/campaign/http_response.sh"
SERVICE="$REPO/lab/vm/flod-lab-aliases"
LAB3_SOURCES="$REPO/lab/vm/source_lab3.txt"

SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o ConnectTimeout=10)
PASS=0
FAIL=0

result() {
    if [ "$2" = "0" ]; then echo "PASS  $1"; PASS=$((PASS + 1)); else echo "FAIL  $1"; FAIL=$((FAIL + 1)); fi
}

attacker() { ssh -i "$ATTACK_KEY" "${SSH_OPTS[@]}" "$ATTACK_HOST" "$@"; }
crowd() { ssh -i "$CROWD_KEY" "${SSH_OPTS[@]}" "$CROWD_HOST" "$@"; }
victim() {
    ssh -i "$VICTIM_KEY" "${SSH_OPTS[@]}" \
        -o "ProxyCommand=ssh -i $GATEWAY_KEY ${SSH_OPTS[*]} -W %h:%p $GATEWAY_HOST" \
        "$VICTIM_HOST" "$@"
}

victim2() {
    ssh -i "$VICTIM_KEY" "${SSH_OPTS[@]}" \
        -o "ProxyCommand=ssh -i $GATEWAY_KEY ${SSH_OPTS[*]} -W %h:%p $GATEWAY_HOST" \
        "$VICTIM2_HOST" "$@"
}

for f in "$RESPONDER" "$SERVICE" "$LAB3_SOURCES"; do
    if [ ! -f "$f" ]; then
        echo "Missing $f" >&2
        exit 2
    fi
done

# The second victim's destinations join the target lists on both traffic hosts,
# so the dataset, the validations and the benchmark share one destination set.
victim2_ip=${VICTIM2_HOST#*@}
for dest in "$victim2_ip" $VICTIM2_ADDRS; do
    for fn in attacker crowd; do
        "$fn" "grep -qx '$dest:$VICTIM2_PORT' /root/targets.txt 2>/dev/null || echo '$dest:$VICTIM2_PORT' >> /root/targets.txt" </dev/null
    done
done

targets=$(attacker 'cat /root/targets.txt' 2>/dev/null | grep -E '^[0-9.]+:[0-9]+$')
if [ -z "$targets" ]; then
    echo "No targets read from /root/targets.txt on the attacker host." >&2
    exit 2
fi
# The first victim answers for its own network only. Targets in the second
# victim's network are served by the second victim.
victim_prefix="${VICTIM_HOST#*@}"
victim_prefix="${victim_prefix%.*}."
victim_targets=$(echo "$targets" | grep "^${victim_prefix//./\\.}")
addrs=$(echo "$victim_targets" | cut -d: -f1 | sort -u | tr '\n' ' ')
ports=$(echo "$victim_targets" | cut -d: -f2 | sort -u | tr '\n' ' ')

# install_service <host function> <config text>: copy the service, write its
# configuration, enable it at boot and restart it now.
install_service() {
    local fn="$1" conf="$2"
    "$fn" 'cat > /etc/init.d/flod-lab-aliases && chmod 755 /etc/init.d/flod-lab-aliases' < "$SERVICE"
    "$fn" "printf '%s\n' '$conf' > /etc/flod-lab-aliases.conf"
    "$fn" 'rc-update add flod-lab-aliases default >/dev/null 2>&1; rc-service flod-lab-aliases restart >/dev/null 2>&1'
}

victim 'cat > /root/http_response.sh && chmod +x /root/http_response.sh' < "$RESPONDER"
install_service victim "ALIASES=\"$addrs\"
LISTEN_PORTS=\"$ports\"
RESPONDER=/root/http_response.sh"
victim2 'cat > /root/http_response.sh && chmod +x /root/http_response.sh' < "$RESPONDER"
install_service victim2 "ALIASES=\"$VICTIM2_ADDRS\"
LISTEN_PORTS=\"$VICTIM2_PORT\"
RESPONDER=/root/http_response.sh"
crowd 'cat > /root/source_lab3.txt' < "$LAB3_SOURCES"
install_service crowd "SOURCE_FILE=/root/source.txt
EXTRA_DEVICE=eth1
EXTRA_SUBNET=192.168.16.0/24
EXTRA_GATEWAY=192.168.16.3
EXTRA_DEST=10.0.0.0/24
EXTRA_SOURCE_FILE=/root/source_lab3.txt
ROUTES=\"$LAB4_ROUTE\""
install_service attacker "SOURCE_FILE=/root/source.txt
ROUTES=\"$LAB4_ROUTE\""

# Alias counts on the generator hosts.
alias_count() {
    "$1" '
dev=$(ip -4 route show default | awk "{print \$5; exit}")
base=$(ip -4 addr show "$dev" | awk "/inet /{print \$2; exit}" | cut -d/ -f1 | cut -d. -f1-3)
echo "$(grep -c "^$base\." /root/source.txt) $(ip -4 -o addr show "$dev" | grep -c "$base\.")"
'
}
for host in crowd attacker; do
    read -r want have < <(alias_count "$host")
    result "The $host host holds its ${want:-?} source addresses" \
        "$([ -n "${want:-}" ] && [ "${have:-0}" -ge "${want:-1}" ] && echo 0 || echo 1)"
done

have3=$(crowd 'ip -4 -o addr show eth1 | grep -c "192\.168\.16\."')
result "The crowd host holds its 96 lab3 source addresses and its own" \
    "$([ "${have3:-0}" -ge 97 ] && echo 0 || echo 1)"
lab3_path=$(crowd 'ip route get 10.0.0.20 from 192.168.16.4 2>&1')
result "A lab3 source reaches the victim through the lab3 interface" \
    "$(echo "$lab3_path" | grep -q 'dev eth1' && echo 0 || echo 1)"
lab1_path=$(crowd 'ip route get 10.0.0.20 from 192.168.15.4 2>&1')
result "A lab1 source keeps the default route" \
    "$(echo "$lab1_path" | grep -q 'dev eth0' && echo 0 || echo 1)"

enabled=1
victim 'rc-update show default | grep -q flod-lab-aliases' && victim2 'rc-update show default | grep -q flod-lab-aliases' \
    && crowd 'rc-update show default | grep -q flod-lab-aliases' \
    && attacker 'rc-update show default | grep -q flod-lab-aliases' && enabled=0
result "The boot service is enabled on the victim, second victim, crowd and attacker hosts" "$enabled"

# The second victim holds each of its destinations, and the first victim holds none of them.
for dest in $VICTIM2_ADDRS; do
    result "The second victim holds $dest" \
        "$(victim2 "ip -4 -o addr show | grep -q ' $dest/'" </dev/null >/dev/null 2>&1 && echo 0 || echo 1)"
done
result "The first victim holds no address of the second victim's network" \
    "$(victim "ip -4 -o addr show | grep -q ' 192\\.168\\.17\\.'" </dev/null >/dev/null 2>&1 && echo 1 || echo 0)"

lab4_path=$(attacker "ip route get ${VICTIM2_HOST#*@} 2>&1")
result "The attacker reaches the second victim through the gateway" \
    "$(echo "$lab4_path" | grep -q 'via 192.168.15.3' && echo 0 || echo 1)"
if attacker "nc -z -w 3 ${VICTIM2_HOST#*@} $VICTIM2_PORT" < /dev/null >/dev/null 2>&1; then
    result "The second victim ${VICTIM2_HOST#*@}:$VICTIM2_PORT answers from the attacker host" 0
else
    result "The second victim ${VICTIM2_HOST#*@}:$VICTIM2_PORT answers from the attacker host" 1
fi

# Every target answers from the crowd host (stdin from /dev/null so ssh does
# not read the rest of the list).
while IFS=: read -r ip port; do
    if crowd "nc -z -w 3 $ip $port" < /dev/null >/dev/null 2>&1; then
        result "$ip:$port answers from the crowd host" 0
    else
        result "$ip:$port answers from the crowd host" 1
    fi
done <<< "$targets"

echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
