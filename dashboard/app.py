from pathlib import Path

import pandas as pd
import streamlit as st

from jarvis_ids.config import load_config
from jarvis_ids.evaluate import evaluate_dataset
from jarvis_ids.pipeline import detect_events
from jarvis_ids.store import load_alerts, update_alert

CONFIG = load_config()
ARTIFACTS = Path("artifacts")
DB_PATH = Path(CONFIG.get("database", "artifacts/jarvis_ids.db"))
EVAL_PATH = ARTIFACTS / "evaluation.json"

st.set_page_config(page_title="JARVIS-IDS", layout="wide")
st.title("JARVIS-IDS")
st.caption("Network intrusion detection and alert triage")
st.caption("This page refreshes every 5 seconds while website monitoring is running.")


@st.fragment(run_every="5s")
def live_status():
    live_file = Path(CONFIG.get("watch", {}).get("events_file", "data/live_events.csv"))
    if live_file.exists():
        with live_file.open(encoding="utf-8") as handle:
            count = max(sum(1 for _ in handle) - 1, 0)
        st.info(f"Live website events received: {count}")
    else:
        st.info("No live website feed yet. Start `python -m jarvis_ids watch` and send events from the site.")


live_status()

with st.sidebar:
    st.header("Run")
    input_path = st.text_input("Input CSV or PCAP", "data/network_events.csv")
    if st.button("Evaluate and detect"):
        evaluate_dataset(input_path, ARTIFACTS)
        detect_events(input_path, ARTIFACTS)
        st.success("Detection run complete.")
    status_filter = st.selectbox(
        "Status",
        ["all", "new", "investigating", "false_positive", "closed"],
    )
    severity_filter = st.selectbox(
        "Severity",
        ["all", "critical", "high", "medium", "low"],
    )

@st.fragment(run_every="5s")
def alert_board():
    if not DB_PATH.exists() and not (ARTIFACTS / "alerts.csv").exists():
        st.warning("No alerts yet. Run detection from the sidebar or with `python -m jarvis_ids run`.")
        return

    alerts = load_alerts(DB_PATH) if DB_PATH.exists() else pd.read_csv(ARTIFACTS / "alerts.csv")
    if status_filter != "all" and "status" in alerts.columns:
        alerts = alerts[alerts["status"] == status_filter]
    if severity_filter != "all":
        alerts = alerts[alerts["severity"] == severity_filter]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Alerts", len(alerts))
    c2.metric("Critical", int((alerts["severity"] == "critical").sum()) if not alerts.empty else 0)
    c3.metric("High", int((alerts["severity"] == "high").sum()) if not alerts.empty else 0)
    c4.metric("Open", int((alerts.get("status", pd.Series(dtype=str)) == "new").sum()) if not alerts.empty else 0)

    if alerts.empty:
        st.info("No alerts match the current filters.")
    else:
        left, right = st.columns(2)
        left.subheader("Severity")
        left.bar_chart(alerts["severity"].value_counts())
        right.subheader("Attack types")
        right.bar_chart(alerts["attack_type"].value_counts())
        st.subheader("Alert queue")
        st.dataframe(alerts, width="stretch")

        st.subheader("Update alert")
        alert_id = st.selectbox("Alert", alerts["alert_id"].tolist())
        new_status = st.selectbox("New status", ["new", "investigating", "false_positive", "closed"])
        notes = st.text_area("Notes")
        if st.button("Save status"):
            update_alert(DB_PATH, alert_id, new_status, notes)
            st.success(f"{alert_id} updated.")

    if EVAL_PATH.exists():
        st.subheader("Held-out host evaluation")
        st.json(EVAL_PATH.read_text(encoding="utf-8"))


alert_board()
