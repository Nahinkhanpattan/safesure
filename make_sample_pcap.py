from __future__ import annotations

from scapy.all import IP, TCP, UDP, Ether, wrpcap  # type: ignore


def main() -> int:
    pkts = []

    # Fake “normal” web-ish traffic
    for i in range(1, 21):
        pkts.append(
            Ether()
            / IP(src="192.168.1.50", dst="93.184.216.34")
            / TCP(sport=50000 + i, dport=443)
        )

    # Fake suspicious port traffic (23)
    for i in range(1, 6):
        pkts.append(
            Ether()
            / IP(src="10.0.0.66", dst="10.0.0.1")
            / TCP(sport=40000 + i, dport=23)
        )

    # Fake port fanout (scan-like)
    for dport in range(1000, 1035):
        pkts.append(Ether() / IP(src="172.16.0.99", dst="172.16.0.1") / TCP(sport=33333, dport=dport))

    # Some UDP noise
    for i in range(1, 11):
        pkts.append(Ether() / IP(src="192.168.1.77", dst="8.8.8.8") / UDP(sport=60000 + i, dport=53))

    out = "sample.pcap"
    wrpcap(out, pkts)
    print(f"Wrote {out} with {len(pkts)} packets")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

