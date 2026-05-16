from __future__ import annotations

import streamlit as st

from shared import (
    ActionLayer,
    block_unblock_panel,
    collection_counts,
    connect,
    insert_demo_data,
    load_blocked,
    render_header,
    sidebar_controls,
    bootstrap,
)


bootstrap()
client, db_name = connect()
db = client[db_name]

limit, severity, src_ip_filter, apply_os_blocking = sidebar_controls()
actions = ActionLayer(enable_blocking=bool(apply_os_blocking))

counts = collection_counts(db)
render_header(db_name, counts)

st.markdown("### Blocked IPs")

packets_total, alerts_total, blocked_total = counts
if packets_total == 0 and alerts_total == 0 and blocked_total == 0:
    st.info("Your collections are empty. Insert demo data to populate the dashboard.")
    if st.button("Insert demo data", type="primary"):
        insert_demo_data(db)
        st.success("Inserted demo data. Reloading…")
        st.rerun()

block_unblock_panel(db, actions=actions, apply_os_blocking=apply_os_blocking)

blocked = load_blocked(db, limit=limit)
st.dataframe(blocked, width="stretch", height=600)