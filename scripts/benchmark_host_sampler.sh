#!/bin/sh
# benchmark_host_sampler.sh: records host level performance counters once per
# interval, for scripts/benchmark_live.sh. It runs on any Linux host in the
# lab (the gateway, the victim, the traffic generators), so every device can
# be compared phase by phase.
#
# Plain POSIX sh and awk, busybox compatible, reads /proc only. Counters are
# written cumulative; scripts/analyze_victim_metrics.py turns consecutive
# samples into rates.
#
# Two files are written:
#   <out>        one row per sample: CPU jiffies, context switches, load,
#                memory, TCP/UDP/ICMP/IP counters, listen queue drops, SYN
#                cookies, socket counts, connection tracking
#   <out>.net    one row per sample and interface: bytes, packets, errors
#                and drops in each direction
#
# Usage:
#   benchmark_host_sampler.sh <interval-secs> <out-csv> [iface-list]
# iface-list is a comma separated list, or "all" (the default) for every
# interface except lo.
set -u

INTERVAL="${1:?interval seconds required}"
OUT="${2:?output csv path required}"
IFACES="${3:-all}"

case "$INTERVAL" in *[!0-9.]*|'') echo "invalid interval: $INTERVAL" >&2; exit 1 ;; esac
case "$IFACES" in *[!A-Za-z0-9_.:,-]*|'') echo "invalid interface list: $IFACES" >&2; exit 1 ;; esac

NETOUT="${OUT}.net"

echo "epoch,uptime,cpu_user,cpu_nice,cpu_system,cpu_idle,cpu_iowait,cpu_irq,cpu_softirq,cpu_steal,ctxt,forks,procs_running,load1,load5,load15,mem_total_kb,mem_free_kb,mem_avail_kb,swap_free_kb,tcp_ActiveOpens,tcp_PassiveOpens,tcp_AttemptFails,tcp_EstabResets,tcp_CurrEstab,tcp_InSegs,tcp_OutSegs,tcp_RetransSegs,tcp_InErrs,tcp_OutRsts,udp_InDatagrams,udp_NoPorts,udp_InErrors,udp_OutDatagrams,udp_RcvbufErrors,icmp_InMsgs,icmp_OutMsgs,icmp_InEchos,icmp_OutEchoReps,icmp_InDestUnreachs,ip_InReceives,ip_InDiscards,ip_InDelivers,ip_OutRequests,ip_ForwDatagrams,ip_OutDiscards,ext_ListenOverflows,ext_ListenDrops,ext_SyncookiesSent,ext_SyncookiesRecv,ext_SyncookiesFailed,ext_TCPTimeouts,ext_TCPReqQFullDrop,ext_TCPReqQFullDoCookies,ext_TCPBacklogDrop,ext_TCPSynRetrans,sock_tcp_inuse,sock_tcp_orphan,sock_tcp_tw,sock_tcp_alloc,sock_tcp_mem,sock_udp_inuse,ct_count,ct_max" > "$OUT"
echo "epoch,uptime,iface,rx_bytes,rx_packets,rx_errs,rx_drop,tx_bytes,tx_packets,tx_errs,tx_drop" > "$NETOUT"

AWK_PROG='
BEGIN {
    n = split("tcp_ActiveOpens tcp_PassiveOpens tcp_AttemptFails tcp_EstabResets tcp_CurrEstab tcp_InSegs tcp_OutSegs tcp_RetransSegs tcp_InErrs tcp_OutRsts udp_InDatagrams udp_NoPorts udp_InErrors udp_OutDatagrams udp_RcvbufErrors icmp_InMsgs icmp_OutMsgs icmp_InEchos icmp_OutEchoReps icmp_InDestUnreachs ip_InReceives ip_InDiscards ip_InDelivers ip_OutRequests ip_ForwDatagrams ip_OutDiscards ext_ListenOverflows ext_ListenDrops ext_SyncookiesSent ext_SyncookiesRecv ext_SyncookiesFailed ext_TCPTimeouts ext_TCPReqQFullDrop ext_TCPReqQFullDoCookies ext_TCPBacklogDrop ext_TCPSynRetrans", order, " ")
    prefix["Tcp:"] = "tcp"; prefix["Udp:"] = "udp"; prefix["Icmp:"] = "icmp"
    prefix["Ip:"] = "ip"; prefix["TcpExt:"] = "ext"
    nif = split(ifaces, want, ",")
}
FILENAME == "/proc/uptime" { up = $1 }
FILENAME == "/proc/stat" {
    if ($1 == "cpu") { for (i = 2; i <= 9; i++) cpu[i] = $i }
    else if ($1 == "ctxt") ctxt = $2
    else if ($1 == "processes") forks = $2
    else if ($1 == "procs_running") running = $2
}
FILENAME == "/proc/loadavg" { l1 = $1; l5 = $2; l15 = $3 }
FILENAME == "/proc/meminfo" {
    if ($1 == "MemTotal:") mt = $2
    else if ($1 == "MemFree:") mf = $2
    else if ($1 == "MemAvailable:") ma = $2
    else if ($1 == "SwapFree:") sf = $2
}
FILENAME == "/proc/net/snmp" || FILENAME == "/proc/net/netstat" {
    p = $1
    if (!(p in prefix)) next
    key = FILENAME p
    if (!(key in seen)) {
        seen[key] = 1
        for (i = 2; i <= NF; i++) hdr[key, i] = $i
    } else {
        for (i = 2; i <= NF; i++) val[prefix[p] "_" hdr[key, i]] = $i
    }
}
FILENAME == "/proc/net/sockstat" {
    if ($1 == "TCP:") { st["inuse"] = $3; st["orphan"] = $5; st["tw"] = $7; st["alloc"] = $9; st["mem"] = $11 }
    else if ($1 == "UDP:") { su = $3 }
}
FILENAME == "/proc/net/dev" {
    line = $0
    if (line !~ /:/) next
    sub(/:/, " ", line)
    m = split(line, f, " ")
    name = f[1]
    if (name == "lo") next
    ok = 0
    for (j = 1; j <= nif; j++) if (want[j] == "all" || want[j] == name) ok = 1
    if (!ok) next
    printf "%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n", ep, up, name, f[2], f[3], f[4], f[5], f[10], f[11], f[12], f[13] >> netout
}
END {
    printf "%s,%s", ep, up
    for (i = 2; i <= 9; i++) printf ",%s", cpu[i]
    printf ",%s,%s,%s,%s,%s,%s,%s,%s,%s,%s", ctxt, forks, running, l1, l5, l15, mt, mf, ma, sf
    for (i = 1; i <= n; i++) printf ",%s", val[order[i]]
    printf ",%s,%s,%s,%s,%s,%s,%s,%s\n", st["inuse"], st["orphan"], st["tw"], st["alloc"], st["mem"], su, ctc, ctm
}'

while true; do
    ep=$(date +%s)
    ctc=""; ctm=""
    [ -r /proc/sys/net/netfilter/nf_conntrack_count ] && ctc=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null)
    [ -r /proc/sys/net/netfilter/nf_conntrack_max ] && ctm=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null)
    awk -v ep="$ep" -v ifaces="$IFACES" -v netout="$NETOUT" -v ctc="$ctc" -v ctm="$ctm" "$AWK_PROG" \
        /proc/uptime /proc/stat /proc/loadavg /proc/meminfo /proc/net/snmp /proc/net/netstat /proc/net/sockstat /proc/net/dev >> "$OUT" 2>/dev/null
    sleep "$INTERVAL"
done
