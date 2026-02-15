#!/usr/bin/env python3
"""Write a minimal pcap for tests (scapy)."""

import os
import sys
_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

try:
    from scapy.all import IP, TCP, wrpcap
except ImportError:
    print("scapy required")
    sys.exit(1)

def main():
    out = os.path.join(os.path.dirname(__file__), "sample.pcap")
    pkts = []
    for i in range(20):
        pkt = IP(src="192.168.1.10", dst="10.0.0.1") / TCP(sport=40000 + i, dport=80, flags="S")
        pkts.append(pkt)
    wrpcap(out, pkts)
    print("Wrote", out)

if __name__ == "__main__":
    main()
