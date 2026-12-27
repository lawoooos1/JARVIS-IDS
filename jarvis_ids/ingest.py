from __future__ import annotations

from pathlib import Path

import pandas as pd

REQUIRED_COLUMNS = ("src_ip", "dst_ip", "port", "bytes")
OPTIONAL_COLUMNS = ("timestamp", "protocol", "packets", "duration_ms", "label")


def load_events(path: str | Path) -> pd.DataFrame:
    """Load CSV or PCAP events and normalize column types."""
    csv_path = Path(path)
    if not csv_path.exists():
        raise FileNotFoundError(f"Event file not found: {csv_path}")

    if csv_path.suffix.lower() in {".pcap", ".pcapng", ".cap"}:
        from jarvis_ids.pcap import read_pcap

        df = read_pcap(csv_path)
    else:
        df = pd.read_csv(csv_path, sep=None, engine="python")
    df.columns = [str(col).strip() for col in df.columns]

    missing = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(missing)}")

    events = df.copy()
    events["src_ip"] = events["src_ip"].astype(str)
    events["dst_ip"] = events["dst_ip"].astype(str)
    events["port"] = pd.to_numeric(events["port"], errors="coerce").astype("Int64")
    events["bytes"] = pd.to_numeric(events["bytes"], errors="coerce")

    if events["port"].isna().any() or events["bytes"].isna().any():
        raise ValueError("port and bytes must be numeric")

    events["port"] = events["port"].astype(int)
    events["bytes"] = events["bytes"].astype(int)

    if "timestamp" in events.columns:
        events["timestamp"] = pd.to_datetime(events["timestamp"], errors="coerce")
        if events["timestamp"].isna().any():
            raise ValueError("timestamp values must be parseable datetimes")
        events = events.sort_values("timestamp").reset_index(drop=True)
    else:
        events["timestamp"] = pd.NaT

    if "protocol" not in events.columns:
        events["protocol"] = "unknown"
    else:
        events["protocol"] = events["protocol"].astype(str)

    if "packets" not in events.columns:
        events["packets"] = 1
    else:
        events["packets"] = pd.to_numeric(events["packets"], errors="coerce").fillna(1).astype(int)

    if "duration_ms" not in events.columns:
        events["duration_ms"] = 0
    else:
        events["duration_ms"] = (
            pd.to_numeric(events["duration_ms"], errors="coerce").fillna(0).astype(int)
        )

    if "label" in events.columns:
        events["label"] = events["label"].astype(str)
    else:
        events["label"] = pd.NA

    if "http_path" not in events.columns:
        events["http_path"] = ""
    else:
        events["http_path"] = events["http_path"].fillna("").astype(str)

    if "http_method" not in events.columns:
        events["http_method"] = ""
    else:
        events["http_method"] = events["http_method"].fillna("").astype(str)

    if "http_status" not in events.columns:
        events["http_status"] = 0
    else:
        events["http_status"] = (
            pd.to_numeric(events["http_status"], errors="coerce").fillna(0).astype(int)
        )

    return events


def has_timestamps(events: pd.DataFrame) -> bool:
    return events["timestamp"].notna().all()


def has_labels(events: pd.DataFrame) -> bool:
    return "label" in events.columns and events["label"].notna().all()
