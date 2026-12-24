import streamlit as st

st.set_page_config(page_title="WAF Dashboard")

st.title("🛡️ Hybrid Web Application Firewall")

st.success("Dashboard is working!")

st.write("Welcome to the WAF Security Dashboard")

st.metric("Total Requests", 120)

st.metric("Malicious Requests", 98)

st.metric("Normal Requests", 20)