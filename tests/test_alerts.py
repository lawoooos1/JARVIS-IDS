import pandas as pd

from jarvis_ids.alerts import build_alerts


def test_alerts_are_deduplicated():
    detections = pd.DataFrame(
        [
            {
                "src_ip": "10.0.0.1",
                "window_start": pd.Timestamp("2026-12-01 08:00:00"),
                "attack_type": "port_scan",
                "event_count": 8,
                "unique_ports": 8,
                "unique_dst": 1,
                "bytes_sum": 800,
                "reasons": ["Contacted 8 unique ports"],
                "first_seen": pd.Timestamp("2026-12-01 08:00:00"),
            },
            {
                "src_ip": "10.0.0.1",
                "window_start": pd.Timestamp("2026-12-01 08:00:00"),
                "attack_type": "port_scan",
                "event_count": 8,
                "unique_ports": 8,
                "unique_dst": 1,
                "bytes_sum": 800,
                "reasons": ["Contacted 8 unique ports"],
                "first_seen": pd.Timestamp("2026-12-01 08:00:00"),
            },
        ]
    )
    alerts = build_alerts(detections)
    assert len(alerts) == 1
    assert str(alerts.iloc[0]["alert_id"]).startswith("ALERT-")
    assert "8 unique ports" in alerts.iloc[0]["evidence"]
