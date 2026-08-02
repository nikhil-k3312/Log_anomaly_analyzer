"""
dashboard.py

Streamlit dashboard for the SSH log anomaly analyzer.

Run:
    streamlit run dashboard.py
"""

import streamlit as st
import pandas as pd
import altair as alt
from log_parser import parse_log_file, parse_line
from analyzer import run_all_detections

st.set_page_config(page_title="SSH Log Anomaly Analyzer", page_icon="🛡️", layout="wide")

st.title("🛡️ SSH Log Anomaly Analyzer")
st.caption("A lightweight mini-SIEM: parses auth logs and flags brute-force, password spray, and impossible-travel patterns.")

with st.sidebar:
    st.header("Log source")
    source = st.radio("Choose input", ["Use sample_logs/auth.log", "Upload a log file"])
    if source == "Upload a log file":
        uploaded = st.file_uploader("Upload an auth.log-style file", type=["log", "txt"])
    else:
        uploaded = None
    st.divider()
    st.markdown("**Detection thresholds** (see `analyzer.py`)")
    st.code(
        "Brute force: 10+ failed / 5 min\n"
        "Password spray: 5+ users / 5 min\n"
        "Impossible travel: 2 IPs < 8 min apart",
        language="text",
    )

# --- Load data ---
if uploaded is not None:
    lines = uploaded.read().decode("utf-8", errors="ignore").splitlines()
    records = [r for r in (parse_line(l) for l in lines) if r]
    df = pd.DataFrame(records)
    if not df.empty:
        df = df.sort_values("timestamp").reset_index(drop=True)
else:
    df = parse_log_file("sample_logs/auth.log")

if df.empty:
    st.warning("No parseable log lines found. Expecting standard sshd auth.log format.")
    st.stop()

alerts = run_all_detections(df)

# --- Top stats ---
c1, c2, c3, c4 = st.columns(4)
c1.metric("Log lines parsed", len(df))
c2.metric("Unique source IPs", df["ip"].nunique())
c3.metric("Failed logins", int((df["status"] == "failed").sum()))
c4.metric("Alerts raised", len(alerts))

st.divider()

# --- Alerts table ---
st.subheader("🚨 Alerts")
if alerts.empty:
    st.success("No suspicious patterns detected in this log.")
else:
    def severity_color(sev):
        return {"High": "🔴", "Medium": "🟠", "Low": "🟡"}.get(sev, "⚪")

    display = alerts.copy()
    display["severity"] = display["severity"].apply(lambda s: f"{severity_color(s)} {s}")
    display = display.rename(columns={
        "type": "Type", "severity": "Severity", "source_ip": "Source",
        "detail": "Detail", "first_seen": "First Seen",
    })
    st.dataframe(display, use_container_width=True, hide_index=True)

    csv = alerts.to_csv(index=False).encode("utf-8")
    st.download_button("⬇ Export alerts as CSV", csv, "alerts.csv", "text/csv")

st.divider()

# --- Activity timeline ---
st.subheader("📈 Login activity over time")
timeline = df.copy()
timeline["minute"] = timeline["timestamp"].dt.floor("5min")
agg = timeline.groupby(["minute", "status"]).size().reset_index(name="count")
chart = alt.Chart(agg).mark_area(opacity=0.7).encode(
    x=alt.X("minute:T", title="Time"),
    y=alt.Y("count:Q", title="Login attempts", stack=True),
    color=alt.Color("status:N", scale=alt.Scale(domain=["success", "failed"], range=["#2E7D5B", "#C6862B"]), title="Status"),
    tooltip=["minute", "status", "count"],
).properties(height=280)
st.altair_chart(chart, use_container_width=True)

# --- Top source IPs ---
st.subheader("🌐 Top source IPs by failed attempts")
top_ips = df[df["status"] == "failed"]["ip"].value_counts().reset_index()
top_ips.columns = ["IP", "Failed attempts"]
st.bar_chart(top_ips.set_index("IP").head(10))

with st.expander("View raw parsed log"):
    st.dataframe(df, use_container_width=True, hide_index=True)
