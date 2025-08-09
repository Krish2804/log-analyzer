import streamlit as st
import pandas as pd
from analyzer.parsers import parse_auth_line, parse_access_line
from analyzer.detectors import run_all_detectors, RuleConfig
from analyzer.utils import to_dataframe

st.set_page_config(page_title="Log Analyzer – Suspicious Activity", layout="wide")
st.title("🕵️ Log Analyzer – Suspicious Activity")

with st.sidebar:
    st.header("Detection thresholds")
    ssh_fail_threshold = st.number_input("SSH fails per IP per minute", 1, 1000, 5)
    ssh_success_after = st.number_input("Flag success after this many fails", 1, 1000, 5)
    sudo_fail_threshold = st.number_input("Sudo failures per host per minute", 1, 1000, 3)
    web_burst_threshold = st.number_input("HTTP requests per IP per minute", 10, 100000, 120)
    web_4xx_threshold = st.number_input("4xx per IP per minute", 1, 100000, 20)

uploaded = st.file_uploader("Upload a log file (.log or .txt). You can upload multiple.", accept_multiple_files=True)

def parse_uploaded(files):
    rows = []
    for f in files or []:
        for raw in f.read().decode(errors="ignore").splitlines():
            rec = parse_auth_line(raw)
            if rec:
                rows.append(rec); continue
            rec = parse_access_line(raw)
            if rec:
                rows.append(rec)
    return rows

if uploaded:
    cfg = RuleConfig(
        ssh_fail_threshold_per_ip_per_minute=ssh_fail_threshold,
        ssh_success_after_multiple_fails=ssh_success_after,
        sudo_fail_threshold_per_host_per_minute=sudo_fail_threshold,
        web_burst_threshold_per_ip_per_minute=web_burst_threshold,
        web_4xx_threshold_per_ip_per_minute=web_4xx_threshold
    )
    records = parse_uploaded(uploaded)
    df = to_dataframe(records)
    st.subheader("Parsed records")
    st.dataframe(df.head(300), use_container_width=True)

    alerts = run_all_detectors(df.to_dict(orient="records"), cfg)
    df_alerts = pd.DataFrame(alerts)
    st.subheader(f"Alerts ({len(df_alerts)})")
    if df_alerts.empty:
        st.success("No alerts detected with current thresholds.")
    else:
        st.dataframe(df_alerts, use_container_width=True)
        st.download_button("Download alerts CSV", df_alerts.to_csv(index=False).encode(), "alerts.csv", "text/csv")

    # Quick summaries
    st.subheader("Quick summaries")
    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Total records", len(df))
    with col2:
        st.metric("Auth events", int((df["source"] == "auth").sum()) if not df.empty else 0)
    with col3:
        st.metric("Web events", int((df["source"] == "web").sum()) if not df.empty else 0)
else:
    st.info("Upload one or more .log files to begin.")

