from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from jarvis_ids.capture import capture_live
from jarvis_ids.config import load_config
from jarvis_ids.evaluate import evaluate_dataset
from jarvis_ids.pipeline import detect_events
from jarvis_ids.store import load_alerts, update_alert
from jarvis_ids.watch import serve_watch


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jarvis-ids",
        description="JARVIS-IDS network intrusion detection and alert triage",
    )
    parser.add_argument("--config", default="config/default.json")
    sub = parser.add_subparsers(dest="command", required=True)

    detect = sub.add_parser("detect", help="Run detection on CSV or PCAP input")
    detect.add_argument("--input", default="data/network_events.csv")
    detect.add_argument("--out", default="artifacts")

    evaluate = sub.add_parser("evaluate", help="Evaluate rules and models on held-out hosts")
    evaluate.add_argument("--input", default="data/network_events.csv")
    evaluate.add_argument("--out", default="artifacts")

    run = sub.add_parser("run", help="Evaluate, detect, and prepare the dashboard")
    run.add_argument("--input", default="data/network_events.csv")
    run.add_argument("--out", default="artifacts")

    watch = sub.add_parser("watch", help="Keep checking website events in real time")
    watch.add_argument("--out", default="artifacts")

    dashboard = sub.add_parser("dashboard", help="Open the alert triage dashboard")
    dashboard.add_argument("--port", type=int, default=8501)

    capture = sub.add_parser("capture", help="Capture live traffic to a PCAP, then detect")
    capture.add_argument("--seconds", type=int, default=30)
    capture.add_argument("--iface", default=None)
    capture.add_argument("--pcap", default="artifacts/live.pcap")
    capture.add_argument("--out", default="artifacts")

    alerts = sub.add_parser("alerts", help="List stored alerts")
    alerts.add_argument("--status", default=None)

    update = sub.add_parser("update-alert", help="Update alert status")
    update.add_argument("alert_id")
    update.add_argument("--status", required=True)
    update.add_argument("--notes", default="")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    config = load_config(args.config)

    if args.command == "detect":
        result = detect_events(args.input, args.out, args.config)
        print(f"Events:  {len(result['events'])}")
        print(f"Windows: {len(result['windows'])}")
        print(f"Alerts:  {len(result['alerts'])}")
        print(f"Wrote detection artifacts to {Path(args.out).resolve()}")
        return

    if args.command == "evaluate":
        results = evaluate_dataset(args.input, args.out, args.config)
        print(json.dumps(
            {
                "hosts_test": results["hosts_test"],
                "rules_macro_f1": results["rules"]["macro_f1"],
                "rules_false_positive_rate": results["rules"]["false_positive_rate"],
                "model_macro_f1": results["model"]["macro_f1"],
                "selected_model": results["selected_model"],
                "model_comparison": results["model_comparison"],
            },
            indent=2,
        ))
        print(f"Wrote evaluation artifacts to {Path(args.out).resolve()}")
        return

    if args.command == "run":
        evaluation = evaluate_dataset(args.input, args.out, args.config)
        result = detect_events(args.input, args.out, args.config)
        print(f"Held-out hosts: {evaluation['hosts_test']}")
        print(f"Rule macro F1:  {evaluation['rules']['macro_f1']:.3f}")
        print(f"Model:          {evaluation['selected_model']}")
        print(f"Alerts:         {len(result['alerts'])}")
        print("Open the dashboard with: jarvis-ids dashboard")
        return

    if args.command == "watch":
        serve_watch(args.config, args.out)
        return

    if args.command == "dashboard":
        app = Path("dashboard/app.py")
        if not app.exists():
            raise SystemExit("dashboard/app.py was not found. Run this command from the repository root.")
        raise SystemExit(
            subprocess.call(
                [
                    sys.executable,
                    "-m",
                    "streamlit",
                    "run",
                    str(app),
                    "--server.port",
                    str(args.port),
                ]
            )
        )

    if args.command == "capture":
        pcap_path = capture_live(args.seconds, args.pcap, args.iface)
        result = detect_events(pcap_path, args.out, args.config)
        print(f"Captured packets written to {pcap_path}")
        print(f"Alerts: {len(result['alerts'])}")
        return

    db_path = config.get("database", "artifacts/jarvis_ids.db")
    if args.command == "alerts":
        alerts = load_alerts(db_path)
        if args.status:
            alerts = alerts[alerts["status"] == args.status]
        if alerts.empty:
            print("No alerts found.")
            return
        print(alerts.to_string(index=False))
        return

    update_alert(db_path, args.alert_id, args.status, args.notes)
    print(f"Updated {args.alert_id} to {args.status}")
