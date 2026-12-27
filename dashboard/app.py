from pathlib import Path

import pandas as pd
import streamlit as st

ARTIFACTS = Path("artifacts")
ALERTS_PATH = ARTIFACTS / "alerts.csv"
EVAL_PATH = ARTIFACTS / "evaluation.json"

st.set_page_config(page_title="JARVIS-IDS", layout="wide")
st.title("JARVIS-IDS")
st.caption("Behavior-based network threat triage")

if not ALERTS_PATH.exists():
    st.warning("No alerts found. Run `python -m jarvis_ids detect` first.")
    st.stop()

alerts = pd.read_csv(ALERTS_PATH)
st.metric("Alerts", len(alerts))

left, mid, right = st.columns(3)
left.metric("Critical", int((alerts["severity"] == "critical").sum()) if not alerts.empty else 0)
mid.metric("High", int((alerts["severity"] == "high").sum()) if not alerts.empty else 0)
right.metric("Medium", int((alerts["severity"] == "medium").sum()) if not alerts.empty else 0)

if alerts.empty:
    st.info("No attack alerts in the latest run.")
else:
    st.subheader("Severity")
    st.bar_chart(alerts["severity"].value_counts())
    st.subheader("Attack types")
    st.bar_chart(alerts["attack_type"].value_counts())
    st.subheader("Alert details")
    st.dataframe(alerts, use_container_width=True)

if EVAL_PATH.exists():
    st.subheader("Held-out host evaluation")
    st.json(EVAL_PATH.read_text(encoding="utf-8"))
