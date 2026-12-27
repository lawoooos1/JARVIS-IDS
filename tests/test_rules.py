import pandas as pd

from jarvis_ids.features import window_features
from jarvis_ids.rules import classify_features


def _events(rows):
    frame = pd.DataFrame(rows)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    frame["protocol"] = "tcp"
    frame["packets"] = 1
    frame["duration_ms"] = 20
    frame["label"] = "normal"
    return frame


def test_port_scan_rule():
    rows = [
        {
            "timestamp": f"2026-12-01 08:00:{i:02d}",
            "src_ip": "10.0.0.9",
            "dst_ip": "10.0.0.8",
            "port": 20 + i,
            "bytes": 100,
        }
        for i in range(8)
    ]
    detections = classify_features(window_features(_events(rows)), timed=True)
    assert detections.iloc[0]["attack_type"] == "port_scan"


def test_beaconing_requires_regular_intervals():
    regular = [
        {
            "timestamp": f"2026-12-01 08:0{i}:00",
            "src_ip": "10.0.0.7",
            "dst_ip": "10.0.0.6",
            "port": 443,
            "bytes": 110,
        }
        for i in range(6)
    ]
    detections = classify_features(window_features(_events(regular), window="15min"), timed=True)
    assert detections.iloc[0]["attack_type"] == "beaconing"

    irregular = _events(regular)
    irregular.loc[3, "timestamp"] = pd.Timestamp("2026-12-01 08:03:40")
    irregular.loc[4, "timestamp"] = pd.Timestamp("2026-12-01 08:04:05")
    irregular.loc[5, "timestamp"] = pd.Timestamp("2026-12-01 08:04:50")
    detections = classify_features(window_features(irregular, window="15min"), timed=True)
    assert detections.iloc[0]["attack_type"] == "normal"
