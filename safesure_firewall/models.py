from __future__ import annotations

import datetime as dt
from dataclasses import dataclass


@dataclass(frozen=True)
class PacketEvent:
    ts: dt.datetime
    src_ip: str | None
    dst_ip: str | None
    src_port: int | None
    dst_port: int | None
    protocol: str | None
    length: int | None


@dataclass(frozen=True)
class AlertEvent:
    ts: dt.datetime
    severity: str
    rule_id: str
    src_ip: str | None
    dst_ip: str | None
    message: str

