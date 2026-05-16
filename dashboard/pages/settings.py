import streamlit as st

st.title("⚙️ Settings")

threshold = st.slider("Alert Threshold", 10, 200, 50)

st.write(f"Current threshold: {threshold}")

st.button("Save Settings")