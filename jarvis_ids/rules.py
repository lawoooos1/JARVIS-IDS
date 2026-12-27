from __future__ import annotations

import pandas as pd

ATTACK_TYPES = (
    "data_exfiltration",
    "network_scan",
    "port_scan",
    "brute_force",
    "beaconing",
    "normal",
)

SEVERITY_RANK = {
    "normal": 0,
    "beaconing": 1,
    "port_scan": 1,
    "network_scan": 1,
    "brute_force": 2,
    "data_exfiltration": 3,
}


def _beaconing(row: pd.Series, timed: bool) -> bool:
    base = (
        row["event_count"] >= 6
        and row["unique_dst"] == 1
        and row["unique_ports"] == 1
        and row["avg_bytes"] <= 300
    )
    if not base:
        return False
    if not timed or pd.isna(row.get("interval_cv")):
        return True
    return float(row["interval_cv"]) <= 0.35


def classify_features(features: pd.DataFrame, timed: bool) -> pd.DataFrame:
    """Apply behavior rules to source-level or window-level features."""
    result = features.copy()
    attack_types = []
    reasons = []

    for row in result.itertuples(index=False):
        series = pd.Series(row._asdict())
        attack = "normal"
        reason = ["Activity does not match the current attack rules"]

        if (
            series["max_bytes"] >= 8000
            and series["bytes_sum"] >= 15000
            and series["unique_dst"] <= 2
        ):
            attack = "data_exfiltration"
            reason = [
                f"Max transfer {int(series['max_bytes'])} bytes",
                f"Total bytes {int(series['bytes_sum'])}",
                f"Destination spread {int(series['unique_dst'])}",
            ]
        elif (
            series["unique_dst"] >= 4
            and series["unique_ports"] <= 2
            and series["avg_bytes"] <= 500
            and series["event_count"] >= 4
        ):
            attack = "network_scan"
            reason = [
                f"Contacted {int(series['unique_dst'])} destinations",
                f"Average bytes {int(series['avg_bytes'])}",
                f"{int(series['event_count'])} events from the same source",
            ]
        elif (
            series["unique_ports"] >= 6
            and series["event_count"] >= 6
            and series["avg_bytes"] <= 500
            and series["unique_dst"] <= 2
        ):
            attack = "port_scan"
            reason = [
                f"Contacted {int(series['unique_ports'])} unique ports",
                f"Average bytes {int(series['avg_bytes'])}",
            ]
        elif (
            series["event_count"] >= 6
            and series["unique_dst"] == 1
            and series["unique_ports"] == 1
            and series["avg_bytes"] >= 500
        ):
            attack = "brute_force"
            reason = [
                f"{int(series['event_count'])} repeated attempts to one destination",
                f"Average bytes {int(series['avg_bytes'])}",
            ]
        elif _beaconing(series, timed):
            attack = "beaconing"
            reason = [
                "Repeated small connections to the same destination and port",
            ]
            if timed and pd.notna(series.get("interval_cv")):
                reason.append(
                    f"Interval regularity CV {float(series['interval_cv']):.2f}"
                )
                if pd.notna(series.get("median_interval_s")):
                    reason.append(
                        f"Median interval {float(series['median_interval_s']):.1f}s"
                    )

        attack_types.append(attack)
        reasons.append(reason)

    result["attack_type"] = attack_types
    result["reasons"] = reasons
    return result


def rollup_sources(window_detections: pd.DataFrame) -> pd.DataFrame:
    """Keep the highest-severity detection for each source."""
    rows = []
    for src_ip, group in window_detections.groupby("src_ip", sort=True):
        ranked = group.copy()
        ranked["severity_rank"] = ranked["attack_type"].map(SEVERITY_RANK)
        best = ranked.sort_values(
            ["severity_rank", "event_count"], ascending=[False, False]
        ).iloc[0]
        rows.append(best)
    return pd.DataFrame(rows).drop(columns=["severity_rank"], errors="ignore")
