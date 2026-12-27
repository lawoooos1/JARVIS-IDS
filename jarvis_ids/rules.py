from __future__ import annotations

import pandas as pd

from jarvis_ids.config import load_config

ATTACK_TYPES = (
    "data_exfiltration",
    "network_scan",
    "port_scan",
    "brute_force",
    "beaconing",
    "web_scan",
    "web_brute_force",
    "anomaly",
    "normal",
)

SEVERITY_RANK = {
    "normal": 0,
    "anomaly": 1,
    "beaconing": 1,
    "port_scan": 1,
    "network_scan": 1,
    "brute_force": 2,
    "web_brute_force": 2,
    "web_scan": 1,
    "data_exfiltration": 3,
}


def _beaconing(row: pd.Series, timed: bool, thresholds: dict) -> bool:
    base = (
        row["event_count"] >= thresholds["beacon_min_events"]
        and row["unique_dst"] == 1
        and row["unique_ports"] == 1
        and row["avg_bytes"] <= thresholds["beacon_max_avg_bytes"]
    )
    if not base:
        return False
    if not timed or pd.isna(row.get("interval_cv")):
        return True
    return float(row["interval_cv"]) <= thresholds["beacon_max_interval_cv"]


def classify_features(features: pd.DataFrame, timed: bool, config: dict | None = None) -> pd.DataFrame:
    """Apply behavior rules to source-level or window-level features."""
    thresholds = (config or load_config())["thresholds"]
    result = features.copy()
    attack_types = []
    reasons = []

    for row in result.itertuples(index=False):
        series = pd.Series(row._asdict())
        attack = "normal"
        reason = ["Activity does not match the current attack rules"]

        if (
            series["max_bytes"] >= thresholds["exfil_max_bytes"]
            and series["bytes_sum"] >= thresholds["exfil_bytes_sum"]
            and series["unique_dst"] <= thresholds["exfil_max_dst"]
        ):
            attack = "data_exfiltration"
            reason = [
                f"Max transfer {int(series['max_bytes'])} bytes",
                f"Total bytes {int(series['bytes_sum'])}",
                f"Destination spread {int(series['unique_dst'])}",
            ]
        elif (
            series["unique_dst"] >= thresholds["scan_min_dst"]
            and series["unique_ports"] <= thresholds["scan_max_ports"]
            and series["avg_bytes"] <= thresholds["scan_max_avg_bytes"]
            and series["event_count"] >= thresholds["scan_min_events"]
        ):
            attack = "network_scan"
            reason = [
                f"Contacted {int(series['unique_dst'])} destinations",
                f"Average bytes {int(series['avg_bytes'])}",
                f"{int(series['event_count'])} events from the same source",
            ]
        elif (
            series["unique_ports"] >= thresholds["port_scan_min_ports"]
            and series["event_count"] >= thresholds["port_scan_min_events"]
            and series["avg_bytes"] <= thresholds["port_scan_max_avg_bytes"]
            and series["unique_dst"] <= thresholds["port_scan_max_dst"]
        ):
            attack = "port_scan"
            reason = [
                f"Contacted {int(series['unique_ports'])} unique ports",
                f"Average bytes {int(series['avg_bytes'])}",
            ]
        elif (
            series["event_count"] >= thresholds["brute_min_events"]
            and series["unique_dst"] == 1
            and series["unique_ports"] == 1
            and series["avg_bytes"] >= thresholds["brute_min_avg_bytes"]
        ):
            attack = "brute_force"
            reason = [
                f"{int(series['event_count'])} repeated attempts to one destination",
                f"Average bytes {int(series['avg_bytes'])}",
            ]
        elif (
            int(series.get("auth_failures") or 0) >= thresholds.get("web_brute_min_failures", 6)
            and series["unique_dst"] <= 2
        ):
            attack = "web_brute_force"
            reason = [
                f"{int(series.get('auth_failures') or 0)} failed login or forbidden responses",
                f"{int(series['event_count'])} requests from the same source",
            ]
        elif (
            int(series.get("unique_paths") or 0) >= thresholds.get("web_scan_min_paths", 8)
            and series["event_count"] >= thresholds.get("web_scan_min_events", 8)
        ):
            attack = "web_scan"
            reason = [
                f"Requested {int(series.get('unique_paths') or 0)} different paths",
                f"{int(series['event_count'])} requests from the same source",
            ]
        elif _beaconing(series, timed, thresholds):
            attack = "beaconing"
            reason = [
                "Repeated small connections to the same destination and port",
            ]
            if timed and pd.notna(series.get("interval_cv")):
                reason.append(f"Interval regularity CV {float(series['interval_cv']):.2f}")
                if pd.notna(series.get("median_interval_s")):
                    reason.append(f"Median interval {float(series['median_interval_s']):.1f}s")

        attack_types.append(attack)
        reasons.append(reason)

    result["attack_type"] = attack_types
    result["reasons"] = reasons
    return result


def apply_anomaly_labels(detections: pd.DataFrame) -> pd.DataFrame:
    result = detections.copy()
    if "anomaly" not in result.columns:
        result["anomaly"] = False
    mask = (result["attack_type"] == "normal") & (result["anomaly"].astype(bool))
    result.loc[mask, "attack_type"] = "anomaly"
    result.loc[mask, "reasons"] = result.loc[mask, "reasons"].apply(
        lambda _: ["Behavior differs from the baseline traffic in this capture"]
    )
    return result


def rollup_sources(window_detections: pd.DataFrame) -> pd.DataFrame:
    """Keep the highest-severity detection for each source."""
    rows = []
    for src_ip, group in window_detections.groupby("src_ip", sort=True):
        ranked = group.copy()
        ranked["severity_rank"] = ranked["attack_type"].map(SEVERITY_RANK).fillna(0)
        best = ranked.sort_values(
            ["severity_rank", "event_count"], ascending=[False, False]
        ).iloc[0]
        rows.append(best)
    return pd.DataFrame(rows).drop(columns=["severity_rank"], errors="ignore")
