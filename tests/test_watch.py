from pathlib import Path

import pandas as pd

from jarvis_ids.anomaly import score_anomalies
from jarvis_ids.features import window_features
from jarvis_ids.rules import classify_features
from jarvis_ids.watch import LiveMonitor


def test_live_monitor_appends_website_events(tmp_path: Path):
    config = {
        "watch": {
            "events_file": str(tmp_path / "live.csv"),
            "site_host": "example.test",
        }
    }
    monitor = LiveMonitor(config, out_dir=tmp_path / "artifacts")
    monitor.append_event({"src_ip": "203.0.113.9", "path": "/login", "status": 401, "bytes": 120})
    frame = pd.read_csv(tmp_path / "live.csv")
    assert len(frame) == 1
    assert frame.loc[0, "http_path"] == "/login"
    assert int(frame.loc[0, "http_status"]) == 401


def test_web_scan_rule():
    rows = []
    for i in range(10):
        rows.append(
            {
                "timestamp": f"2026-12-01 08:00:{i:02d}",
                "src_ip": "203.0.113.20",
                "dst_ip": "website",
                "port": 443,
                "bytes": 200,
                "protocol": "http",
                "packets": 1,
                "duration_ms": 20,
                "http_path": f"/page-{i}",
                "http_status": 404,
                "label": "normal",
            }
        )
    frame = pd.DataFrame(rows)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    detections = classify_features(window_features(frame), timed=True)
    assert detections.iloc[0]["attack_type"] == "web_scan"


def test_anomaly_waits_for_a_baseline():
    rows = []
    for i in range(3):
        rows.append(
            {
                "timestamp": f"2026-12-01 08:00:{i:02d}",
                "src_ip": f"203.0.113.{i}",
                "dst_ip": "website",
                "port": 443,
                "bytes": 200,
                "protocol": "http",
                "packets": 1,
                "duration_ms": 20,
                "http_path": "/",
                "http_status": 200,
            }
        )
    frame = pd.DataFrame(rows)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    flags = score_anomalies(window_features(frame))
    assert not flags.any()
