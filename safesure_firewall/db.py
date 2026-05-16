from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from pymongo import ASCENDING, MongoClient
from pymongo.collection import Collection
from pymongo.database import Database


@dataclass(frozen=True)
class Db:
    mongo_uri: str
    db_name: str = "safesure"

    def client(self) -> MongoClient:
        return MongoClient(self.mongo_uri)

    def database(self) -> Database:
        return self.client()[self.db_name]

    def packets(self) -> Collection:
        col = self.database()["packet_logs"]
        _ensure_indexes_packets(col)
        return col

    def alerts(self) -> Collection:
        col = self.database()["alerts"]
        _ensure_indexes_alerts(col)
        return col

    def blocked_ips(self) -> Collection:
        col = self.database()["blocked_ips"]
        _ensure_indexes_blocked(col)
        return col


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _ensure_indexes_packets(col: Collection) -> None:
    col.create_index([("ts", ASCENDING)])
    col.create_index([("src_ip", ASCENDING), ("ts", ASCENDING)])
    col.create_index([("dst_ip", ASCENDING), ("ts", ASCENDING)])
    col.create_index([("dst_port", ASCENDING), ("ts", ASCENDING)])


def _ensure_indexes_alerts(col: Collection) -> None:
    col.create_index([("ts", ASCENDING)])
    col.create_index([("severity", ASCENDING), ("ts", ASCENDING)])
    col.create_index([("rule_id", ASCENDING), ("ts", ASCENDING)])
    col.create_index([("src_ip", ASCENDING), ("ts", ASCENDING)])


def _ensure_indexes_blocked(col: Collection) -> None:
    col.create_index([("ts", ASCENDING)])
    col.create_index([("ip", ASCENDING)], unique=True)

