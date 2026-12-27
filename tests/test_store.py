from pathlib import Path

import pandas as pd

from jarvis_ids.store import load_alerts, replace_alerts, update_alert


def test_alert_status_lifecycle(tmp_path: Path):
    db_path = tmp_path / "ids.db"
    alerts = pd.DataFrame(
        [
            {
                "alert_id": "ALERT-0001",
                "timestamp": "2026-12-01 08:00:00",
                "src_ip": "10.0.0.9",
                "attack_type": "port_scan",
                "severity": "medium",
                "confidence": 88.0,
                "event_count": 8,
                "unique_ports": 8,
                "unique_dst": 1,
                "bytes_sum": 800,
                "evidence": "Contacted 8 unique ports",
                "recommended_action": "Inspect source IP and contacted ports.",
                "ml_prediction": "port_scan",
                "anomaly": False,
                "signature_hits": "",
            }
        ]
    )
    replace_alerts(db_path, alerts, "events.csv", 8)
    update_alert(db_path, "ALERT-0001", "investigating", "checking host")
    stored = load_alerts(db_path)
    assert stored.iloc[0]["status"] == "investigating"
    assert stored.iloc[0]["notes"] == "checking host"
