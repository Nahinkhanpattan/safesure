from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Iterator

from scapy.all import IP, TCP, UDP, PcapReader, sniff  # type: ignore

from .models import PacketEvent


def _now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iter_from_pcap(path: str) -> Iterator[PacketEvent]:
    with PcapReader(path) as reader:
        for pkt in reader:
            yield _to_event(pkt)


def iter_live(*, iface: str | None = None, bpf_filter: str | None = None) -> Iterable[PacketEvent]:
    # scapy.sniff yields packets; we convert to PacketEvent in a generator
    def _gen() -> Iterator[PacketEvent]:
        for pkt in sniff(iface=iface, filter=bpf_filter, store=False):
            yield _to_event(pkt)

    return _gen()


def _to_event(pkt) -> PacketEvent:
    ts = _now_utc()
    src_ip = dst_ip = None
    src_port = dst_port = None
    proto = None
    length = None

    if IP in pkt:
        ip = pkt[IP]
        src_ip = getattr(ip, "src", None)
        dst_ip = getattr(ip, "dst", None)
        proto = "IP"

    if TCP in pkt:
        tcp = pkt[TCP]
        src_port = int(getattr(tcp, "sport", 0)) or None
        dst_port = int(getattr(tcp, "dport", 0)) or None
        proto = "TCP"
    elif UDP in pkt:
        udp = pkt[UDP]
        src_port = int(getattr(udp, "sport", 0)) or None
        dst_port = int(getattr(udp, "dport", 0)) or None
        proto = "UDP"

    try:
        length = int(len(pkt))
    except Exception:
        length = None

    return PacketEvent(
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=proto,
        length=length,
    )

