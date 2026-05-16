import streamlit as st

from shared import bootstrap, collection_counts, connect, insert_demo_data, load_alerts, load_packets, render_header


bootstrap()

client, db_name = connect()
db = client[db_name]
counts = collection_counts(db)
render_header(db_name, counts)

st.markdown(
    """
<style>
  .ss-hero {
    padding: 18px 18px;
    border-radius: 18px;
    border: 1px solid rgba(255,255,255,0.08);
    background: linear-gradient(135deg, rgba(124,58,237,0.18), rgba(59,130,246,0.10), rgba(0,0,0,0));
  }
  .ss-hero h3 { margin: 0 0 6px 0; }
  .ss-hero p { margin: 0; opacity: 0.8; }
</style>
""",
    unsafe_allow_html=True,
)

st.markdown(
    """
<div class="ss-hero">
  <h3>Security console</h3>
  <p>Jump into live traffic, review alerts, and manage blocks.</p>
</div>
""",
    unsafe_allow_html=True,
)

packets_total, alerts_total, blocked_total = counts
if packets_total == 0 and alerts_total == 0 and blocked_total == 0:
    st.info("No data yet. You can insert demo data (or run the monitor) to populate the dashboard.")
    if st.button("Insert demo data", type="primary"):
        insert_demo_data(db)
        st.success("Inserted demo data. Reloading…")
        st.rerun()

st.divider()

c1, c2, c3 = st.columns(3)
with c1:
    st.page_link("pages/dashboard.py", label="Open Dashboard", icon="📊")
with c2:
    st.page_link("pages/alerts.py", label="Open Alerts", icon="🚨")
with c3:
    st.page_link("pages/blocked_IPs.py", label="Manage Blocked IPs", icon="🛑")

st.divider()

left, right = st.columns([1, 1])
with left:
    st.subheader("Latest alerts (preview)")
    preview_alerts = load_alerts(db, limit=10, severity=["high", "medium", "low"], src_ip_filter="")
    if preview_alerts.empty:
        st.caption("No alerts yet.")
    st.dataframe(preview_alerts, width="stretch", height=320)

with right:
    st.subheader("Latest traffic (preview)")
    preview_packets = load_packets(db, limit=10, src_ip_filter="")
    if preview_packets.empty:
        st.caption("No packets yet.")
    st.dataframe(preview_packets, width="stretch", height=320)
