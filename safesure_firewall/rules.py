from __future__ import annotations

import collections
import datetime as dt

from .models import AlertEvent, PacketEvent


class RuleEngine:
    def __init__(
        self,
        *,
        rate_window_seconds: int = 10,
        max_packets_per_window: int = 200,
        suspicious_ports: set[int] | None = None,
        scan_window_seconds: int = 30,
        scan_unique_ports_threshold: int = 25,
    ) -> None:
        self.rate_window = dt.timedelta(seconds=rate_window_seconds)
        self.max_packets = max_packets_per_window
        self.suspicious_ports = suspicious_ports or {23, 445, 3389, 5900}

        self.scan_window = dt.timedelta(seconds=scan_window_seconds)
        self.scan_unique_ports_threshold = scan_unique_ports_threshold

        self._per_ip_times: dict[str, collections.deque[dt.datetime]] = collections.defaultdict(
            collections.deque
        )
        self._per_ip_ports: dict[str, collections.deque[tuple[dt.datetime, int]]] = (
            collections.defaultdict(collections.deque)
        )

    def process(self, pkt: PacketEvent) -> list[AlertEvent]:
        alerts: list[AlertEvent] = []
        if not pkt.src_ip:
            return alerts

        # Rate spike rule
        times = self._per_ip_times[pkt.src_ip]
        times.append(pkt.ts)
        cutoff = pkt.ts - self.rate_window
        while times and times[0] < cutoff:
            times.popleft()
        if len(times) > self.max_packets:
            alerts.append(
                AlertEvent(
                    ts=pkt.ts,
                    severity="high",
                    rule_id="rate_spike",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    message=f"High packet rate from {pkt.src_ip}: {len(times)}/{self.rate_window.seconds}s",
                )
            )

        # Suspicious destination port rule (metadata only)
        if pkt.dst_port is not None and pkt.dst_port in self.suspicious_ports:
            alerts.append(
                AlertEvent(
                    ts=pkt.ts,
                    severity="medium",
                    rule_id="suspicious_port",
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    message=f"Traffic to suspicious port {pkt.dst_port} from {pkt.src_ip}",
                )
            )

        # Port scan-style fanout rule: many unique destination ports in window
        if pkt.dst_port is not None:
            port_deque = self._per_ip_ports[pkt.src_ip]
            port_deque.append((pkt.ts, pkt.dst_port))
            cutoff2 = pkt.ts - self.scan_window
            while port_deque and port_deque[0][0] < cutoff2:
                port_deque.popleft()
            unique_ports = {p for _, p in port_deque}
            if len(unique_ports) >= self.scan_unique_ports_threshold:
                alerts.append(
                    AlertEvent(
                        ts=pkt.ts,
                        severity="high",
                        rule_id="port_fanout",
                        src_ip=pkt.src_ip,
                        dst_ip=pkt.dst_ip,
                        message=(
                            f"Possible port scan from {pkt.src_ip}: "
                            f"{len(unique_ports)} unique dst ports/{self.scan_window.seconds}s"
                        ),
                    )
                )

        return alerts

