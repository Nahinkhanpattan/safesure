from __future__ import annotations

from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from shared import (
    ActionLayer,
    bootstrap,
    collection_counts,
    connect,
    insert_demo_data,
    load_alerts,
    load_packets,
    render_header,
    sidebar_controls,
)


bootstrap()
client, db_name = connect()
db = client[db_name]

limit, severity, src_ip_filter, apply_os_blocking = sidebar_controls()
_ = ActionLayer(enable_blocking=bool(apply_os_blocking))

counts = collection_counts(db)
render_header(db_name, counts)

st.markdown("### Dashboard")

packets_total, alerts_total, blocked_total = counts
if packets_total == 0 and alerts_total == 0 and blocked_total == 0:
    st.info("Your collections are empty. Insert demo data to populate the dashboard.")
    if st.button("Insert demo data", type="primary"):
        insert_demo_data(db)
        st.success("Inserted demo data. Reloading…")
        st.rerun()

packets = load_packets(db, limit=limit, src_ip_filter=src_ip_filter)
alerts = load_alerts(db, limit=limit, severity=severity, src_ip_filter=src_ip_filter)

now = datetime.now(timezone.utc)
last_seen = None
if not packets.empty and "ts" in packets.columns:
    try:
        last_seen = pd.to_datetime(packets["ts"], utc=True).max()
    except Exception:
        last_seen = None

k1, k2, k3, k4 = st.columns(4)
with k1:
    st.metric("Packets (loaded)", int(len(packets)))
with k2:
    st.metric("Alerts (loaded)", int(len(alerts)))
with k3:
    st.metric("Blocked IPs (total)", blocked_total)
with k4:
    delta = None
    if isinstance(last_seen, pd.Timestamp):
        age_s = int((now - last_seen.to_pydatetime()).total_seconds())
        delta = f"{age_s}s ago"
    st.metric("Latest packet", "OK" if last_seen is not None else "—", delta=delta)

st.divider()

left, right = st.columns([1, 1])
with left:
    st.subheader("Top talkers")
    if not packets.empty and "src_ip" in packets.columns:
        top = packets["src_ip"].dropna().value_counts().head(15).rename_axis("src_ip").reset_index(name="count")
        st.bar_chart(top.set_index("src_ip"))
    else:
        st.info("No packet data yet.")

with right:
    st.subheader("Alerts by severity")
    if not alerts.empty and "severity" in alerts.columns:
        sev = alerts["severity"].fillna("unknown").value_counts().rename_axis("severity").reset_index(name="count")
        st.bar_chart(sev.set_index("severity"))
    else:
        st.info("No alerts yet.")