from __future__ import annotations

import streamlit as st

from shared import (
    bootstrap,
    collection_counts,
    connect,
    insert_demo_data,
    load_alerts,
    render_header,
    sidebar_controls,
)


bootstrap()
client, db_name = connect()
db = client[db_name]

limit, severity, src_ip_filter, apply_os_blocking = sidebar_controls()
counts = collection_counts(db)
render_header(db_name, counts)

st.markdown("### Alerts")

packets_total, alerts_total, blocked_total = counts
if packets_total == 0 and alerts_total == 0 and blocked_total == 0:
    st.info("Your collections are empty. Insert demo data to populate Alerts.")
    if st.button("Insert demo data", type="primary"):
        insert_demo_data(db)
        st.success("Inserted demo data. Reloading…")
        st.rerun()

alerts = load_alerts(db, limit=limit, severity=severity, src_ip_filter=src_ip_filter)
if alerts.empty:
    st.warning("No alerts found for the current filters.")
st.dataframe(alerts, width="stretch", height=600)