from __future__ import annotations

import os
import sys
from pathlib import Path

import pandas as pd
import streamlit as st
from dotenv import load_dotenv
from pymongo import MongoClient

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from safesure_firewall.actions import ActionLayer  # noqa: E402
from safesure_firewall.db import utcnow  # noqa: E402


def bootstrap() -> None:
    """
    Shared initialization for all Streamlit pages.
    Ensures project root imports work even when running from dashboard/.
    """
    load_dotenv()

    st.set_page_config(page_title="Safe-Sure Firewall", layout="wide")

    st.markdown(
        """
<style>
  .block-container { padding-top: 1.25rem; padding-bottom: 1.0rem; }
  div[data-testid="stMetric"] { background: rgba(255,255,255,0.03); border: 1px solid rgba(255,255,255,0.08);
    padding: 14px 16px; border-radius: 14px; }
  .ss-muted { opacity: 0.75; font-size: 0.95rem; }
</style>
""",
        unsafe_allow_html=True,
    )


def connect() -> tuple[MongoClient, str]:
    mongo_uri = os.getenv("MONGO_URI", "").strip()
    db_name = os.getenv("MONGO_DB", "safesure").strip() or "safesure"

    if not mongo_uri:
        st.error("Missing `MONGO_URI` in `.env`. Add it and restart Streamlit.")
        st.stop()

    try:
        client = MongoClient(mongo_uri, serverSelectionTimeoutMS=5000)
        client.admin.command("ping")
    except Exception as e:
        st.error(f"Failed to connect to MongoDB Atlas. {e}")
        st.stop()

    return client, db_name


def collection_counts(db) -> tuple[int, int, int]:
    try:
        packets_total = db["packet_logs"].estimated_document_count()
        alerts_total = db["alerts"].estimated_document_count()
        blocked_total = db["blocked_ips"].estimated_document_count()
        return int(packets_total), int(alerts_total), int(blocked_total)
    except Exception:
        return 0, 0, 0


def insert_demo_data(db) -> None:
    now = utcnow()
    db["packet_logs"].insert_many(
        [
            {
                "ts": now,
                "src_ip": "192.168.1.50",
                "dst_ip": "93.184.216.34",
                "src_port": 50123,
                "dst_port": 443,
                "protocol": "TCP",
                "length": 60,
            },
            {
                "ts": now,
                "src_ip": "10.0.0.66",
                "dst_ip": "10.0.0.1",
                "src_port": 40001,
                "dst_port": 23,
                "protocol": "TCP",
                "length": 60,
            },
            {
                "ts": now,
                "src_ip": "172.16.0.99",
                "dst_ip": "172.16.0.1",
                "src_port": 33333,
                "dst_port": 1007,
                "protocol": "TCP",
                "length": 60,
            },
        ]
    )
    db["alerts"].insert_many(
        [
            {
                "ts": now,
                "severity": "medium",
                "rule_id": "suspicious_port",
                "src_ip": "10.0.0.66",
                "dst_ip": "10.0.0.1",
                "message": "Traffic to suspicious port 23 from 10.0.0.66",
            },
            {
                "ts": now,
                "severity": "high",
                "rule_id": "port_fanout",
                "src_ip": "172.16.0.99",
                "dst_ip": "172.16.0.1",
                "message": "Possible port scan from 172.16.0.99: many unique dst ports/30s",
            },
        ]
    )


def to_df(cursor) -> pd.DataFrame:
    rows = list(cursor)
    if not rows:
        return pd.DataFrame()
    for r in rows:
        r["_id"] = str(r.get("_id"))
    return pd.DataFrame(rows)


def sidebar_controls() -> tuple[int, list[str], str, bool]:
    with st.sidebar:
        st.markdown("### View")
        limit = st.number_input("Rows to load", min_value=50, max_value=5000, value=500, step=50)
        severity = st.multiselect("Alert severity", ["high", "medium", "low"], default=["high", "medium", "low"])
        st.divider()
        st.markdown("### Actions")
        apply_os_blocking = st.checkbox(
            "Apply OS blocking (Windows Firewall / iptables)",
            value=False,
            help="Requires admin privileges. If disabled, we only write to MongoDB.",
        )
        st.divider()
        st.markdown("### Filters")
        src_ip_filter = st.text_input("Source IP contains", value="")

    return int(limit), list(severity), src_ip_filter, bool(apply_os_blocking)


def render_header(db_name: str, counts: tuple[int, int, int]) -> None:
    st.markdown("## Safe-Sure Firewall")
    st.markdown(
        '<div class="ss-muted">Real-time monitoring, alerts, and blocking (MongoDB Atlas)</div>',
        unsafe_allow_html=True,
    )
    p, a, b = counts
    st.caption(f"Data: packet_logs={p} • alerts={a} • blocked_ips={b}")


def load_alerts(db, *, limit: int, severity: list[str], src_ip_filter: str) -> pd.DataFrame:
    q: dict = {}
    if severity:
        q["severity"] = {"$in": severity}
    if src_ip_filter.strip():
        q["src_ip"] = {"$regex": src_ip_filter.strip(), "$options": "i"}
    cur = (
        db["alerts"]
        .find(q, projection={"ts": 1, "severity": 1, "rule_id": 1, "src_ip": 1, "dst_ip": 1, "message": 1})
        .sort("ts", -1)
        .limit(int(limit))
    )
    return to_df(cur)


def load_packets(db, *, limit: int, src_ip_filter: str) -> pd.DataFrame:
    q: dict = {}
    if src_ip_filter.strip():
        q["src_ip"] = {"$regex": src_ip_filter.strip(), "$options": "i"}
    cur = (
        db["packet_logs"]
        .find(
            q,
            projection={"ts": 1, "src_ip": 1, "dst_ip": 1, "src_port": 1, "dst_port": 1, "protocol": 1, "length": 1},
        )
        .sort("ts", -1)
        .limit(int(limit))
    )
    return to_df(cur)


def load_blocked(db, *, limit: int) -> pd.DataFrame:
    cur = (
        db["blocked_ips"]
        .find({}, projection={"ts": 1, "ip": 1, "reason": 1, "active": 1})
        .sort("ts", -1)
        .limit(int(limit))
    )
    return to_df(cur)


def block_unblock_panel(db, *, actions: ActionLayer, apply_os_blocking: bool) -> None:
    with st.expander("Block / Unblock", expanded=True):
        a1, a2 = st.columns([1, 1])
        with a1:
            st.markdown("#### Block an IP")
            with st.form("block_form", clear_on_submit=False):
                ip_to_block = st.text_input("IP address", placeholder="e.g. 203.0.113.10")
                reason = st.text_input("Reason", value="manual block from dashboard")
                do_block = st.form_submit_button("Block", type="primary")
            if do_block:
                ip = ip_to_block.strip()
                if not ip:
                    st.error("Enter an IP address.")
                else:
                    db["blocked_ips"].update_one(
                        {"ip": ip},
                        {
                            "$set": {"ip": ip, "reason": reason.strip() or "manual block", "active": True},
                            "$setOnInsert": {"ts": utcnow()},
                        },
                        upsert=True,
                    )
                    ok, msg = actions.block_ip(ip, reason=reason.strip() or "manual block")
                    if apply_os_blocking:
                        st.success(f"Mongo updated. OS blocking: ok={ok}. {msg}")
                    else:
                        st.success("Mongo updated (OS blocking disabled).")
                    st.rerun()

        with a2:
            st.markdown("#### Unblock an IP")
            with st.form("unblock_form", clear_on_submit=False):
                ip_to_unblock = st.text_input("IP address ", placeholder="e.g. 203.0.113.10")
                do_unblock = st.form_submit_button("Unblock")
            if do_unblock:
                ip = ip_to_unblock.strip()
                if not ip:
                    st.error("Enter an IP address.")
                else:
                    db["blocked_ips"].update_one({"ip": ip}, {"$set": {"active": False}}, upsert=False)
                    ok, msg = actions.unblock_ip(ip)
                    if apply_os_blocking:
                        st.success(f"Mongo updated. OS unblock: ok={ok}. {msg}")
                    else:
                        st.success("Mongo updated (OS blocking disabled).")
                    st.rerun()

