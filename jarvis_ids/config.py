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
        "web_brute_min_failures": 6,
        "web_scan_min_paths": 8,
        "web_scan_min_events": 8,
    },
    "anomaly": {"enabled": True, "contamination": 0.08},
    "watch": {
        "host": "127.0.0.1",
        "port": 8787,
        "token": "",
        "site_host": "website",
        "events_file": "data/live_events.csv",
        "interval_seconds": 5,
    },
}


def load_config(path: str | Path | None = None) -> dict:
    config = deepcopy(FALLBACK_CONFIG)
    config_path = Path(path) if path else DEFAULT_CONFIG_PATH
    if config_path.exists():
        loaded = json.loads(config_path.read_text(encoding="utf-8"))
        config.update({k: v for k, v in loaded.items() if k not in {"thresholds", "anomaly", "watch"}})
        config["thresholds"].update(loaded.get("thresholds", {}))
        config["anomaly"].update(loaded.get("anomaly", {}))
        config["watch"].update(loaded.get("watch", {}))
    return config
