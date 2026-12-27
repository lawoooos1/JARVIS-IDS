from __future__ import annotations

import numpy as np
import pandas as pd

from jarvis_ids.ingest import has_timestamps

FEATURE_COLUMNS = [
    "event_count",
    "bytes_sum",
    "avg_bytes",
    "max_bytes",
    "unique_ports",
    "unique_dst",
    "packets_sum",
    "avg_duration_ms",
    "interval_cv",
    "median_interval_s",
]


def _interval_stats(timestamps: pd.Series) -> tuple[float, float]:
    if timestamps.notna().sum() < 3:
        return (np.nan, np.nan)
    deltas = timestamps.sort_values().diff().dt.total_seconds().dropna()
    if deltas.empty:
        return (np.nan, np.nan)
    mean = float(deltas.mean())
    median = float(deltas.median())
    if mean == 0:
        return (0.0, median)
    return (float(deltas.std(ddof=0) / mean), median)


def _aggregate(group: pd.DataFrame) -> pd.Series:
    interval_cv, median_interval_s = _interval_stats(group["timestamp"])
    event_count = int(len(group))
    bytes_sum = int(group["bytes"].sum())
    return pd.Series(
        {
            "event_count": event_count,
            "bytes_sum": bytes_sum,
            "avg_bytes": int(bytes_sum // event_count) if event_count else 0,
            "max_bytes": int(group["bytes"].max()),
            "unique_ports": int(group["port"].nunique()),
            "unique_dst": int(group["dst_ip"].nunique()),
            "packets_sum": int(group["packets"].sum()),
            "avg_duration_ms": float(group["duration_ms"].mean()),
            "interval_cv": interval_cv,
            "median_interval_s": median_interval_s,
            "unique_paths": int(
                group.loc[group["http_path"].fillna("") != "", "http_path"].nunique()
            )
            if "http_path" in group.columns
            else 0,
            "auth_failures": int(pd.to_numeric(group["http_status"], errors="coerce").fillna(0).isin([401, 403]).sum())
            if "http_status" in group.columns
            else 0,
            "first_seen": group["timestamp"].min(),
            "last_seen": group["timestamp"].max(),
        }
    )


def source_features(events: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for src_ip, group in events.groupby("src_ip", sort=True):
        stats = _aggregate(group)
        stats["src_ip"] = src_ip
        if "label" in group.columns and group["label"].notna().all():
            stats["label"] = group["label"].mode().iloc[0]
        rows.append(stats)
    return pd.DataFrame(rows)


def window_features(events: pd.DataFrame, window: str = "5min") -> pd.DataFrame:
    if not has_timestamps(events):
        features = source_features(events)
        features["window_start"] = pd.NaT
        return features

    framed = events.copy()
    framed["window_start"] = framed["timestamp"].dt.floor(window)
    rows = []
    for (src_ip, window_start), group in framed.groupby(["src_ip", "window_start"], sort=True):
        stats = _aggregate(group)
        stats["src_ip"] = src_ip
        stats["window_start"] = window_start
        if "label" in group.columns and group["label"].notna().all():
            stats["label"] = group["label"].mode().iloc[0]
        rows.append(stats)
    return pd.DataFrame(rows)
