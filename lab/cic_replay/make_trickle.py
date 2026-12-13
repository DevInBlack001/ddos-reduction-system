#!/usr/bin/env python3
"""
Writes a small pcap of benign-looking UDP packets to the two CIC victim
IPs, for a low-rate warm-up trickle loop (see README.md: Stage 1's
capture loop only checks for window-close when a matching packet
arrives, so a genuinely silent veth pair never finishes warm-up).

Only writes a pcap file; never opens a raw socket, so this needs no
capability grant beyond whatever already lets python3 write a file.
"""
import random
import sys

from scapy.all import Ether, IP, UDP, wrpcap

if len(sys.argv) != 3:
    print(f"usage: {sys.argv[0]} <veth-rx-mac> <output-pcap-path>")
    sys.exit(1)

dst_mac = sys.argv[1]
out_path = sys.argv[2]

VICTIMS = ["192.168.50.4", "172.16.0.5"]
SRC_POOL = [f"198.51.100.{i}" for i in range(2, 30)]

pkts = []
for _ in range(40):
    dst = random.choice(VICTIMS)
    src = random.choice(SRC_POOL)
    pkts.append(
        Ether(dst=dst_mac)
        / IP(src=src, dst=dst)
        / UDP(sport=random.randint(1024, 65535), dport=53)
    )
wrpcap(out_path, pkts)
print(f"[+] wrote {len(pkts)} packets to {out_path}")
