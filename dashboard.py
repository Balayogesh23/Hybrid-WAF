import ast
import json
import time
from pathlib import Path

import pandas as pd
import requests
import streamlit as st


st.set_page_config(
    page_title="Hybrid WAF Security Operations",
    page_icon="shield",
    layout="wide",
    initial_sidebar_state="expanded",
)

BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "waf_logs.jsonl"
RULE_ENGINE_FILE = BASE_DIR / "rule_engine.py"
SVM_MODEL_FILE = (
    BASE_DIR / "transformer" / "payload_experiment"
    / "structured_model" / "payload_model.pkl"
)
SVM_VECTORIZER_FILE = (
    BASE_DIR / "transformer" / "payload_experiment"
    / "structured_model" / "payload_vectorizer.pkl"
)
DISTILBERT_DIR = BASE_DIR / "transformer" / "runtime_distilbert"
FLASK_BASE_URL = "http://127.0.0.1:5001"


def read_source_constant(filename: str, constant_name: str, default=None):
    """Read a simple integer constant without importing the Flask/model stack."""
    try:
        tree = ast.parse((BASE_DIR / filename).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, ast.Name)
                        and target.id == constant_name
                        and isinstance(node.value, ast.Constant)
                    ):
                        return node.value.value
    except (OSError, SyntaxError):
        pass
    return default


BLOCK_THRESHOLD = read_source_constant("waf.py", "BLOCK_THRESHOLD", 5)
ML_SCORE = read_source_constant("waf.py", "ML_SCORE", 5)


@st.cache_data(ttl=2)
def load_logs():
    records = []
    if LOG_FILE.exists():
        try:
            with LOG_FILE.open("r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        record = json.loads(line)
                        if isinstance(record, dict):
                            records.append(record)
                    except json.JSONDecodeError:
                        continue
        except OSError:
            return pd.DataFrame()

    if not records:
        return pd.DataFrame()

    df = pd.DataFrame(records)

    for column in ("method", "path", "action"):
        if column not in df.columns:
            df[column] = ""
        df[column] = df[column].fillna("").astype(str)

    for column in ("rule_score", "ml_score", "risk_score"):
        if column not in df.columns:
            df[column] = 0
        df[column] = pd.to_numeric(df[column], errors="coerce").fillna(0)

    if "reasons" not in df.columns:
        df["reasons"] = [[] for _ in range(len(df))]
    df["reasons"] = df["reasons"].apply(
        lambda value: value if isinstance(value, list) else []
    )

    if "timestamp" not in df.columns:
        df["timestamp"] = ""

    df["timestamp_parsed"] = pd.to_datetime(
        df["timestamp"], errors="coerce"
    )
    df["action"] = df["action"].str.upper()
    return df


@st.cache_data(ttl=2)
def check_flask_status():
    try:
        response = requests.get(
            f"{FLASK_BASE_URL}/test", timeout=1.5
        )
        return True, response.status_code
    except requests.RequestException:
        return False, None


def normalize_action(action: str) -> str:
    action = str(action).upper()
    if action == "BLOCKED":
        return "BLOCK"
    if action == "ALLOWED":
        return "ALLOW"
    return action or "UNKNOWN"


def derive_attack_categories(df: pd.DataFrame):
    categories = {}
    reason_categories = (
        ("SQL Injection", "SQL Injection"),
        ("XSS", "XSS"),
        ("Cross-Site", "XSS"),
        ("Path Traversal", "Path Traversal"),
        ("Command Injection", "Command Injection"),
        ("CRLF", "CRLF / Header Injection"),
        ("Header Injection", "CRLF / Header Injection"),
        ("Server-Side Include", "Server-Side Include"),
        ("Backup File", "Sensitive File"),
        ("Null Byte", "Null Byte"),
    )

    for reasons in df.get("reasons", []):
        for reason in reasons:
            reason_text = str(reason)
            for needle, category in reason_categories:
                if needle.lower() in reason_text.lower():
                    categories[category] = categories.get(category, 0) + 1
                    break
    return categories


st.markdown(
    """
    <style>
    html, body, [class*="css"]  {
        font-family: "Inter", "Segoe UI", sans-serif;
    }
    .stApp {
        background: #080d17;
        color: #e8eef8;
    }
    [data-testid="stSidebar"] {
        background: #0d1626;
        border-right: 1px solid #1a2a43;
    }
    [data-testid="stSidebar"] .stRadio label {
        padding: 9px 10px;
        border-radius: 8px;
    }
    [data-testid="stMetric"] {
        background: #101827;
        border: 1px solid #1d2b43;
        border-radius: 10px;
        padding: 16px;
    }
    [data-testid="stMetricLabel"] {
        color: #9fb0c7;
    }
    [data-testid="stMetricValue"] {
        color: #f4f7fb;
    }
    .section-heading {
        font-size: 1.28rem;
        font-weight: 650;
        letter-spacing: 0.01em;
        margin: 6px 0 14px 0;
        color: #edf4ff;
    }
    .panel {
        background: #101827;
        border: 1px solid #1d2b43;
        border-radius: 10px;
        padding: 14px;
    }
    .status-online {
        color: #59d39c;
        font-weight: 650;
    }
    .status-offline {
        color: #ff7b7b;
        font-weight: 650;
    }
    .block-pill, .allow-pill, .suspicious-pill {
        display: inline-block;
        padding: 3px 9px;
        border-radius: 999px;
        font-weight: 700;
        font-size: 0.78rem;
    }
    .block-pill { background: #451f2a; color: #ff9da9; }
    .allow-pill { background: #17382f; color: #77ddb2; }
    .suspicious-pill { background: #49381d; color: #ffd17a; }
    </style>
    """,
    unsafe_allow_html=True,
)


with st.sidebar:
    st.markdown("### WAF")
    st.caption("Security Operations Dashboard")
    page = st.radio(
        "Navigation",
        [
            "WAF Dashboard",
            "Live Monitoring",
            "Request Analysis",
            "Security Logs",
            "System Information",
        ],
        label_visibility="collapsed",
    )
    st.divider()
    flask_online, flask_status = check_flask_status()
    if flask_online:
        st.markdown(
            '<span class="status-online">● Flask WAF Online</span>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<span class="status-offline">● Flask WAF Offline</span>',
            unsafe_allow_html=True,
        )
    st.caption("Refreshes against the JSONL log")


def overview_page(df: pd.DataFrame):
    st.markdown('<div class="section-heading">Security Overview</div>', unsafe_allow_html=True)

    if df.empty:
        total = blocked = allowed = suspicious = 0
        malicious_percent = 0.0
    else:
        total = len(df)
        blocked = int(df["action"].eq("BLOCKED").sum())
        allowed = int(df["action"].eq("ALLOWED").sum())
        suspicious = int(df["action"].eq("SUSPICIOUS").sum())
        malicious_percent = (
            (blocked + suspicious) / total * 100 if total else 0.0
        )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Inspected", f"{total:,}")
    c2.metric("Blocked", f"{blocked:,}")
    c3.metric("Allowed", f"{allowed:,}")
    c4.metric("Malicious / Suspicious", f"{malicious_percent:.1f}%")

    st.caption(
        "Malicious percentage includes recorded BLOCKED and SUSPICIOUS actions."
    )

    left, right = st.columns(2)
    with left:
        st.markdown("#### Decision Distribution")
        if df.empty:
            st.info("No request logs are available.")
        else:
            action_counts = pd.DataFrame(
                {
                    "Decision": ["Allowed", "Blocked", "Suspicious"],
                    "Requests": [allowed, blocked, suspicious],
                }
            )
            st.bar_chart(
                action_counts.set_index("Decision"),
                color="#4b8df8",
                height=280,
            )

    with right:
        st.markdown("#### Detection Statistics")
        if df.empty:
            st.info("Detection statistics will appear after requests are logged.")
        else:
            rule_detected = int(
                (df["rule_score"].fillna(0) > 0).sum()
            )
            ml_detected = int(
                (df["ml_score"].fillna(0) > 0).sum()
            )
            stats = pd.DataFrame(
                [
                    {"Detector": "Rule engine", "Requests": rule_detected},
                    {"Detector": "ML / Hybrid score", "Requests": ml_detected},
                    {"Detector": "Total suspicious", "Requests": blocked + suspicious},
                ]
            )
            st.dataframe(
                stats,
                width="stretch",
                hide_index=True,
            )

    st.markdown("#### Request Activity")
    if df.empty or df["timestamp_parsed"].notna().sum() == 0:
        st.info("No timestamped activity is available.")
    else:
        activity = (
            df.dropna(subset=["timestamp_parsed"])
            .set_index("timestamp_parsed")
            .resample("1h")
            .size()
            .rename("Requests")
            .reset_index()
            .rename(columns={"timestamp_parsed": "Time"})
        )
        st.line_chart(activity.set_index("Time"), height=260)

    st.markdown("#### Attack Category Distribution")
    categories = derive_attack_categories(df)
    if categories:
        category_df = pd.DataFrame(
            sorted(categories.items(), key=lambda item: item[1], reverse=True),
            columns=["Category", "Requests"],
        )
        st.bar_chart(
            category_df.set_index("Category"),
            color="#6d9df5",
            height=300,
        )
    else:
        st.info(
            "No attack category can be derived: category fields or "
            "category-bearing detection reasons are absent."
        )


@st.fragment(run_every="3s")
def live_monitoring_page(df: pd.DataFrame):
    st.markdown('<div class="section-heading">Live Monitoring</div>', unsafe_allow_html=True)
    refreshed_df = load_logs()

    if refreshed_df.empty:
        st.info("No newly recorded WAF requests.")
        st.caption("Waiting for records in waf_logs.jsonl")
        return

    recent = refreshed_df.sort_values(
        "timestamp_parsed", na_position="first"
    ).tail(100).iloc[::-1].copy()

    table = pd.DataFrame(
        {
            "Timestamp": recent["timestamp"].fillna("").astype(str),
            "Method": recent["method"].fillna("").astype(str),
            "URL / Path": recent["path"].fillna("").astype(str),
            "Decision": recent["action"].map(normalize_action),
            "Risk Score": recent["risk_score"],
        }
    )
    st.dataframe(
        table,
        width="stretch",
        hide_index=True,
        height=520,
        column_config={
            "Decision": st.column_config.TextColumn(
                "Final Decision", help="BLOCK, ALLOW, or other logged action"
            )
        },
    )
    st.caption("Last 100 records • Auto-refreshes every 3 seconds")


def request_analysis_page(df: pd.DataFrame):
    st.markdown('<div class="section-heading">Request Analysis</div>', unsafe_allow_html=True)
    flask_online, flask_status = check_flask_status()
    if not flask_online:
        st.warning(
            "The local Flask WAF is not reachable at "
            f"{FLASK_BASE_URL}. Start it before sending test requests."
        )

    method = st.radio(
        "HTTP method",
        options=["GET", "POST"],
        horizontal=True,
    )
    payload = st.text_area(
        "HTTP payload",
        height=150,
        placeholder="Enter a payload, query value, or request body...",
    )

    if st.button("Send to WAF", type="primary", disabled=not flask_online):
        if not payload.strip():
            st.warning("Enter a payload before sending it to the WAF.")
        else:
            before_count = len(load_logs())
            try:
                if method == "GET":
                    response = requests.get(
                        f"{FLASK_BASE_URL}/test",
                        params={"payload": payload},
                        timeout=10,
                    )
                else:
                    response = requests.post(
                        f"{FLASK_BASE_URL}/test",
                        data=payload,
                        headers={"Content-Type": "text/plain"},
                        timeout=10,
                    )

                log_record = None
                for _ in range(10):
                    load_logs.clear()
                    latest = load_logs()
                    if len(latest) > before_count:
                        log_record = latest.iloc[-1].to_dict()
                        break
                    time.sleep(0.1)

                if response.status_code == 403:
                    decision = "BLOCK"
                elif log_record:
                    decision = normalize_action(log_record.get("action", ""))
                else:
                    decision = "ALLOW" if response.status_code < 400 else "UNKNOWN"

                c1, c2 = st.columns([1, 3])
                with c1:
                    st.metric("HTTP Status", response.status_code)
                    if decision == "BLOCK":
                        st.markdown(
                            '<span class="block-pill">BLOCK</span>',
                            unsafe_allow_html=True,
                        )
                    elif decision == "ALLOW":
                        st.markdown(
                            '<span class="allow-pill">ALLOW</span>',
                            unsafe_allow_html=True,
                        )
                    else:
                        st.markdown(
                            '<span class="suspicious-pill">' + decision + '</span>',
                            unsafe_allow_html=True,
                        )
                with c2:
                    st.markdown("**Backend response**")
                    st.code(response.text[:2000] or "(empty response)", language=None)

                if log_record:
                    st.markdown("**Recorded detection information**")
                    detail = pd.DataFrame(
                        [
                            {"Field": "Rule score", "Value": log_record.get("rule_score", 0)},
                            {"Field": "ML score", "Value": log_record.get("ml_score", 0)},
                            {"Field": "Risk score", "Value": log_record.get("risk_score", 0)},
                            {
                                "Field": "Reasons",
                                "Value": "; ".join(log_record.get("reasons", []))
                                if log_record.get("reasons")
                                else "None recorded",
                            },
                        ]
                    )
                    st.dataframe(detail, width="stretch", hide_index=True)
                else:
                    st.info(
                        "The response was received, but no matching new JSONL record "
                        "was observed."
                    )
            except requests.RequestException as exc:
                st.error(f"Request failed: {exc}")


def security_logs_page(df: pd.DataFrame):
    st.markdown('<div class="section-heading">Security Logs</div>', unsafe_allow_html=True)

    if df.empty:
        st.info("No security logs are available.")
        return

    c1, c2, c3 = st.columns([1, 1, 2])
    actions = ["ALL"] + sorted(df["action"].dropna().unique().tolist())
    action_filter = c1.selectbox("Decision", actions)

    category_options = ["ALL"]
    category_map = {}
    for index, reasons in df.get("reasons", pd.Series()).items():
        derived = derive_attack_categories(pd.DataFrame({"reasons": [reasons]}))
        for category in derived:
            category_options.append(category)
            category_map.setdefault(category, set()).add(index)
    category_options = ["ALL"] + sorted(set(category_options) - {"ALL"})
    category_filter = c2.selectbox("Attack category", category_options)

    search = c3.text_input("Search method, path, or reason")

    filtered = df.copy()
    if action_filter != "ALL":
        filtered = filtered[filtered["action"].eq(action_filter)]
    if category_filter != "ALL":
        matching_indices = category_map.get(category_filter, set())
        filtered = filtered.loc[filtered.index.intersection(matching_indices)]

    if search:
        searchable = (
            filtered["method"].astype(str)
            + " "
            + filtered["path"].astype(str)
            + " "
            + filtered["reasons"].apply(
                lambda reasons: " ".join(str(reason) for reason in reasons)
            )
        )
        filtered = filtered[
            searchable.str.contains(search, case=False, na=False)
        ]

    display = filtered.copy().sort_values(
        "timestamp_parsed", ascending=False, na_position="last"
    )
    table = pd.DataFrame(
        {
            "Timestamp": display["timestamp"].fillna("").astype(str),
            "Method": display["method"].fillna("").astype(str),
            "URL / Path": display["path"].fillna("").astype(str),
            "Decision": display["action"].map(normalize_action),
            "Rule Score": display["rule_score"],
            "ML Score": display["ml_score"],
            "Risk Score": display["risk_score"],
            "Reasons": display["reasons"].apply(
                lambda reasons: "; ".join(str(reason) for reason in reasons)
                if reasons else ""
            ),
        }
    )
    st.dataframe(
        table,
        width="stretch",
        hide_index=True,
        height=520,
    )
    st.caption(f"{len(table):,} matching records")

    csv_data = display.to_csv(index=False).encode("utf-8")
    st.download_button(
        "Download filtered logs as CSV",
        data=csv_data,
        file_name="waf_security_logs.csv",
        mime="text/csv",
        type="secondary",
    )


def system_information_page():
    st.markdown('<div class="section-heading">System Information</div>', unsafe_allow_html=True)

    flask_online, flask_status = check_flask_status()
    components = [
        (
            "Flask backend",
            "Online" if flask_online else "Offline",
            f"{FLASK_BASE_URL}/test"
            + (f" (HTTP {flask_status})" if flask_status is not None else ""),
        ),
        (
            "Rule-based detection engine",
            "Available" if RULE_ENGINE_FILE.exists() else "Unavailable",
            str(RULE_ENGINE_FILE),
        ),
        (
            "Linear SVM classifier",
            "Available" if SVM_MODEL_FILE.exists() else "Unavailable",
            str(SVM_MODEL_FILE),
        ),
        (
            "TF-IDF feature extraction",
            "Available" if SVM_VECTORIZER_FILE.exists() else "Unavailable",
            str(SVM_VECTORIZER_FILE),
        ),
        (
            "Selective DistilBERT",
            "Available" if DISTILBERT_DIR.exists() else "Unavailable",
            str(DISTILBERT_DIR),
        ),
        (
            "Blocking threshold",
            str(BLOCK_THRESHOLD),
            "Read from BLOCK_THRESHOLD in waf.py",
        ),
        (
            "ML score",
            str(ML_SCORE),
            "Read from ML_SCORE in waf.py",
        ),
    ]
    st.dataframe(
        pd.DataFrame(
            components,
            columns=["Component", "Status", "Source"],
        ),
        width="stretch",
        hide_index=True,
    )


df = load_logs()

if page == "WAF Dashboard":
    overview_page(df)
elif page == "Live Monitoring":
    live_monitoring_page(df)
elif page == "Request Analysis":
    request_analysis_page(df)
elif page == "Security Logs":
    security_logs_page(df)
elif page == "System Information":
    system_information_page()
