from __future__ import annotations

import argparse
import os
from urllib.parse import urlparse
from collections import defaultdict

from dotenv import load_dotenv

from .actions import ActionLayer
from .db import Db, utcnow
from .ingest import iter_from_pcap, iter_live
from .rules import RuleEngine


def main() -> int:
    load_dotenv()
    parser = argparse.ArgumentParser(prog="safesure-firewall")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--pcap", type=str, help="Replay packets from pcap file")
    mode.add_argument("--live", action="store_true", help="Capture live packets (needs privileges)")
    parser.add_argument("--iface", type=str, default=None, help="Interface name for live capture")
    parser.add_argument("--bpf", type=str, default=None, help="BPF capture filter (advanced)")
    parser.add_argument(
        "--mongo-uri",
        type=str,
        default=None,
        help="MongoDB Atlas connection string (or set MONGO_URI in .env)",
    )
    parser.add_argument(
        "--mongo-db",
        type=str,
        default=None,
        help="Mongo database name (or set MONGO_DB in .env)",
    )
    parser.add_argument("--enable-blocking", action="store_true", help="Enable OS-level blocking")
    parser.add_argument("--auto-block", action="store_true", help="Auto-block on high severity alerts")
    args = parser.parse_args()

    mongo_uri = args.mongo_uri or os.environ.get("MONGO_URI")
    mongo_db = args.mongo_db or os.environ.get("MONGO_DB") or "safesure"
    if not mongo_uri:
        raise SystemExit("Missing MongoDB URI. Pass --mongo-uri or set MONGO_URI in .env")

    _validate_mongo_uri(mongo_uri)

    db = Db(mongo_uri=mongo_uri, db_name=mongo_db)
    packets_col = db.packets()
    alerts_col = db.alerts()
    blocked_col = db.blocked_ips()
    rules = RuleEngine()
    actions = ActionLayer(enable_blocking=bool(args.enable_blocking))

    already_blocked: set[str] = set()
    # local dedupe guard: avoid spamming blocks if lots of alerts
    recent_block_attempts = defaultdict(int)

    if args.pcap:
        if not os.path.exists(args.pcap):
            raise SystemExit(
                f"PCAP file not found: {args.pcap}\n"
                "Tip: generate a sample PCAP with `python make_sample_pcap.py` "
                "or pass the correct path to --pcap."
            )
        stream = iter_from_pcap(args.pcap)
        print(f"[safesure] replaying pcap: {args.pcap}")
    else:
        stream = iter_live(iface=args.iface, bpf_filter=args.bpf)
        print(f"[safesure] live capture started iface={args.iface!r}")

    for pkt in stream:
        packets_col.insert_one(
            {
                "ts": pkt.ts,
                "src_ip": pkt.src_ip,
                "dst_ip": pkt.dst_ip,
                "src_port": pkt.src_port,
                "dst_port": pkt.dst_port,
                "protocol": pkt.protocol,
                "length": pkt.length,
            }
        )

        alerts = rules.process(pkt)
        for alert in alerts:
            alerts_col.insert_one(
                {
                    "ts": alert.ts,
                    "severity": alert.severity,
                    "rule_id": alert.rule_id,
                    "src_ip": alert.src_ip,
                    "dst_ip": alert.dst_ip,
                    "message": alert.message,
                }
            )
            print(f"[{alert.severity.upper()}] {alert.rule_id}: {alert.message}")

            if (
                args.auto_block
                and alert.severity.lower() == "high"
                and alert.src_ip
                and alert.src_ip not in already_blocked
            ):
                recent_block_attempts[alert.src_ip] += 1
                if recent_block_attempts[alert.src_ip] <= 3:
                    ok, msg = actions.block_ip(alert.src_ip, reason=f"{alert.rule_id}: {alert.message}")
                    print(f"[block] ok={ok} ip={alert.src_ip} msg={msg}")
                    if ok:
                        already_blocked.add(alert.src_ip)
                        blocked_col.update_one(
                            {"ip": alert.src_ip},
                            {
                                "$set": {
                                    "ip": alert.src_ip,
                                    "reason": f"{alert.rule_id}: {alert.message}",
                                    "active": True,
                                },
                                "$setOnInsert": {"ts": utcnow()},
                            },
                            upsert=True,
                        )

    return 0


def _validate_mongo_uri(mongo_uri: str) -> None:
    if "\n" in mongo_uri or "\r" in mongo_uri:
        raise SystemExit(
            "MongoDB URI contains a newline. Put MONGO_URI on a single line in .env "
            '(copy it from Atlas: Connect → Drivers).'
        )

    if mongo_uri.startswith("mongodb+srv://"):
        parsed = urlparse(mongo_uri)
        host = parsed.hostname or ""
        # Atlas SRV must be a fully-qualified host like: <cluster>.<suffix>.mongodb.net
        if "." not in host or not host.endswith("mongodb.net"):
            raise SystemExit(
                "Invalid Atlas URI host for mongodb+srv://. Use the full host from Atlas "
                '(Connect → Drivers), e.g. "...@predpost.<suffix>.mongodb.net/..."'
            )


if __name__ == "__main__":
    raise SystemExit(main())

