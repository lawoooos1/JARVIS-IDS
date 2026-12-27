from __future__ import annotations

import json
from copy import deepcopy
from pathlib import Path

DEFAULT_CONFIG_PATH = Path("config/default.json")

FALLBACK_CONFIG = {
    "window": "5min",
    "database": "artifacts/jarvis_ids.db",
    "allowlist_src": [],
    "suspicious_ports": [23, 445, 3389, 4444, 5555],
    "thresholds": {
        "exfil_max_bytes": 8000,
        "exfil_bytes_sum": 15000,
        "exfil_max_dst": 2,
        "scan_min_dst": 4,
        "scan_max_ports": 2,
        "scan_max_avg_bytes": 500,
        "scan_min_events": 4,
        "port_scan_min_ports": 6,
        "port_scan_min_events": 6,
        "port_scan_max_avg_bytes": 500,
        "port_scan_max_dst": 2,
        "brute_min_events": 6,
        "brute_min_avg_bytes": 500,
        "beacon_min_events": 6,
        "beacon_max_avg_bytes": 300,
        "beacon_max_interval_cv": 0.35,
    },
    "anomaly": {"enabled": True, "contamination": 0.08},
}


def load_config(path: str | Path | None = None) -> dict:
    config = deepcopy(FALLBACK_CONFIG)
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH
    if config_path.exists():
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
        config.update({k: v for k, v in loaded.items() if k not in {"thresholds", "anomaly"}})
        config["thresholds"].update(loaded.get("thresholds", {}))
        config["anomaly"].update(loaded.get("anomaly", {}))
    return config
