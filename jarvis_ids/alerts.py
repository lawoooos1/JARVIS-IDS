from __future__ import annotations

import hashlib

import pandas as pd

SEVERITY_MAP = {
    "normal": "normal",
    "anomaly": "low",
    "beaconing": "medium",
    "brute_force": "high",
    "port_scan": "medium",
    "network_scan": "medium",
    "data_exfiltration": "critical",
    "web_scan": "medium",
    "web_brute_force": "high",
}

RESPONSE_MAP = {
    "normal": "No action required.",
    "anomaly": "Review the source host for unusual traffic.",
    "beaconing": "Investigate recurring outbound connections.",
    "brute_force": "Investigate repeated authentication attempts.",
    "port_scan": "Inspect source IP and contacted ports.",
    "network_scan": "Investigate destination IP scanning activity.",
    "data_exfiltration": "Investigate outbound data transfer immediately.",
    "web_scan": "Inspect the source IP and the paths it requested.",
    "web_brute_force": "Investigate repeated failed login attempts.",
}

ALERT_COLUMNS = [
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
    "anomaly",
    "signature_hits",
    "status",
]


def build_alerts(detections: pd.DataFrame) -> pd.DataFrame:
    """Create one alert per source, attack type, and window."""
    flagged = detections[detections["attack_type"] != "normal"].copy()
    if flagged.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    flagged = flagged.drop_duplicates(subset=["src_ip", "attack_type", "window_start"])
    flagged = flagged.sort_values(
        ["window_start", "src_ip", "attack_type"], kind="mergesort"
    ).reset_index(drop=True)

    if "signature_hits" in flagged.columns:
        evidence = []
        for reasons, hits in zip(flagged["reasons"], flagged["signature_hits"]):
            text = "; ".join(reasons) if isinstance(reasons, list) else str(reasons)
            if hits:
                text = f"{text}; Suspicious ports {hits}"
            evidence.append(text)
    else:
        evidence = flagged["reasons"].apply(
            lambda items: "; ".join(items) if isinstance(items, list) else str(items)
        )

    alert_ids = []
    for row in flagged.itertuples(index=False):
        key = f"{row.src_ip}|{row.attack_type}|{row.window_start}"
        digest = hashlib.sha1(key.encode("utf-8")).hexdigest()[:8].upper()
        alert_ids.append(f"ALERT-{digest}")

    alerts = pd.DataFrame(
        {
            "alert_id": alert_ids,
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
            "evidence": evidence,
            "recommended_action": flagged["attack_type"].map(RESPONSE_MAP).values,
            "ml_prediction": flagged["ml_prediction"].values
            if "ml_prediction" in flagged.columns
            else [None] * len(flagged),
            "anomaly": flagged["anomaly"].astype(bool).values
            if "anomaly" in flagged.columns
            else [False] * len(flagged),
            "signature_hits": flagged["signature_hits"].values
            if "signature_hits" in flagged.columns
            else [""] * len(flagged),
            "status": ["new"] * len(flagged),
        }
    )
    return alerts
