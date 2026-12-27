from __future__ import annotations

import pandas as pd

SEVERITY_MAP = {
    "normal": "normal",
    "beaconing": "medium",
    "brute_force": "high",
    "port_scan": "medium",
    "network_scan": "medium",
    "data_exfiltration": "critical",
}

RESPONSE_MAP = {
    "normal": "No action required.",
    "beaconing": "Investigate recurring outbound connections.",
    "brute_force": "Investigate repeated authentication attempts.",
    "port_scan": "Inspect source IP and contacted ports.",
    "network_scan": "Investigate destination IP scanning activity.",
    "data_exfiltration": "Investigate outbound data transfer immediately.",
}


def build_alerts(detections: pd.DataFrame) -> pd.DataFrame:
    """Create one alert per source, attack type, and window."""
    flagged = detections[detections["attack_type"] != "normal"].copy()
    if flagged.empty:
        return pd.DataFrame(
            columns=[
                "alert_id",
                "timestamp",
                "src_ip",
                "attack_type",
                "severity",
                "confidence",
                "event_count",
                "unique_ports",
                "unique_dst",
                "bytes_sum",
                "evidence",
                "recommended_action",
                "ml_prediction",
            ]
        )

    flagged = flagged.drop_duplicates(subset=["src_ip", "attack_type", "window_start"])
    flagged = flagged.sort_values(
        ["window_start", "src_ip", "attack_type"], kind="mergesort"
    ).reset_index(drop=True)

    alerts = pd.DataFrame(
        {
            "alert_id": [f"ALERT-{i:04d}" for i in range(1, len(flagged) + 1)],
            "timestamp": flagged["window_start"].where(
                flagged["window_start"].notna(), flagged.get("first_seen")
            ),
            "src_ip": flagged["src_ip"].values,
            "attack_type": flagged["attack_type"].values,
            "severity": flagged["attack_type"].map(SEVERITY_MAP).values,
            "confidence": flagged["confidence"].values
            if "confidence" in flagged.columns
            else [None] * len(flagged),
            "event_count": flagged["event_count"].values,
            "unique_ports": flagged["unique_ports"].values,
            "unique_dst": flagged["unique_dst"].values,
            "bytes_sum": flagged["bytes_sum"].values,
            "evidence": flagged["reasons"].apply(
                lambda items: "; ".join(items) if isinstance(items, list) else str(items)
            ),
            "recommended_action": flagged["attack_type"].map(RESPONSE_MAP).values,
            "ml_prediction": flagged["ml_prediction"].values
            if "ml_prediction" in flagged.columns
            else [None] * len(flagged),
        }
    )
    return alerts
