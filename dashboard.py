
import streamlit as st
import pandas as pd
import json
from pathlib import Path

# =====================================
# PAGE CONFIGURATION
# =====================================

st.set_page_config(
    page_title="Selective Hybrid Web Application Firewall",
    page_icon="🛡️",
    layout="wide"
)

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "waf_logs.jsonl"


# =====================================
# LOAD REAL WAF LOGS
# =====================================

def load_logs():

    records = []

    if LOG_FILE.exists():

        with open(LOG_FILE, "r", encoding="utf-8") as file:

            for line in file:

                try:
                    records.append(json.loads(line))

                except json.JSONDecodeError:
                    continue

    return pd.DataFrame(records)


# =====================================
# DASHBOARD UI
# =====================================

st.title("🛡️ HYBRID WEB APPLICATION FIREWALL")

st.caption("Real-time Security Monitoring Dashboard")

st.divider()


@st.fragment(run_every="2s")
def display_dashboard():

    df = load_logs()

    # =================================
    # SIDEBAR
    # =================================

    st.sidebar.title("WAF Navigation")

    st.sidebar.success("Monitoring Active")

    st.sidebar.write("Rule Engine: Active")
    st.sidebar.write("Linear SVM: Active")
    st.sidebar.write("DistilBERT: Selective")
    st.sidebar.write("Flask WAF: Connected via logs")

    st.sidebar.caption("Refresh interval: 2 seconds")

    # =================================
    # METRICS
    # =================================

    st.subheader("Security Overview")

    if df.empty:

        total = 0
        blocked = 0
        allowed = 0
        suspicious = 0

    else:

        total = len(df)

        blocked = int(
            (df["action"] == "BLOCKED").sum()
        )

        allowed = int(
            (df["action"] == "ALLOWED").sum()
        )

        suspicious = int(
            (df["action"] == "SUSPICIOUS").sum()
        )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Requests", total)
    c2.metric("Blocked Requests", blocked)
    c3.metric("Allowed Requests", allowed)
    c4.metric("Suspicious Requests", suspicious)

    st.divider()

    # =================================
    # ATTACK ANALYTICS
    # =================================

    st.subheader("Request Analytics")

    if not df.empty:

        chart_data = pd.DataFrame({
            "Action": ["Allowed", "Blocked", "Suspicious"],
            "Count": [allowed, blocked, suspicious]
        })

        st.bar_chart(
            chart_data,
            x="Action",
            y="Count"
        )

        st.subheader("Risk Score Analysis")

        st.line_chart(
            df["risk_score"].reset_index(drop=True)
        )

    else:

        st.info(
            "No requests recorded yet. "
            "Send a request to your Flask WAF to see results."
        )

    st.divider()

    # =================================
    # REQUEST LOGS
    # =================================

    st.subheader("Live Request Monitoring")

    if not df.empty:

        display_df = df.iloc[::-1].copy()

        display_df = display_df[
            [
                "timestamp",
                "method",
                "path",
                "rule_score",
                "ml_score",
                "risk_score",
                "action"
            ]
        ]

        st.dataframe(
            display_df,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("Detection Details")

        selected = st.selectbox(
            "Select a request",
            range(len(display_df)),
            format_func=lambda i: (
                f"{display_df.iloc[i]['method']} "
                f"{display_df.iloc[i]['path']} "
                f"— {display_df.iloc[i]['action']}"
            )
        )

        selected_row = display_df.iloc[selected]

        st.write("**Detection reasons:**")

        original_index = display_df.index[selected]

        reasons = df.loc[original_index, "reasons"]

        if reasons:

            for reason in reasons:
                st.write("•", reason)

        else:

            st.write("No detection reasons recorded.")

        st.write(
            "**Risk Score:**",
            selected_row["risk_score"]
        )

    else:

        st.info("Request logs will appear here.")

    st.caption("Data source: Flask WAF waf_logs.jsonl")


display_dashboard()
