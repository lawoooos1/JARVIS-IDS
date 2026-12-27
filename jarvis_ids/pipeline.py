from __future__ import annotations

from pathlib import Path

import pandas as pd

from jarvis_ids.alerts import build_alerts
from jarvis_ids.anomaly import score_anomalies
from jarvis_ids.config import load_config
from jarvis_ids.features import window_features
from jarvis_ids.ingest import has_timestamps, load_events
from jarvis_ids.model import load_model, predict_model
from jarvis_ids.rules import apply_anomaly_labels, classify_features, rollup_sources
from jarvis_ids.signatures import apply_allowlist, signature_hits
from jarvis_ids.store import replace_alerts


def detect_events(
    input_path: str | Path,
    out_dir: str | Path,
    config_path: str | Path | None = None,
) -> dict[str, pd.DataFrame]:
    config = load_config(config_path)
    events = apply_allowlist(load_events(input_path), config.get("allowlist_src", []))
    timed = has_timestamps(events)
    windows = window_features(events, window=config.get("window", "5min"))
    windows = classify_features(windows, timed=timed, config=config)
    windows["signature_hits"] = signature_hits(
        events,
        windows,
        config.get("suspicious_ports", []),
        window=config.get("window", "5min"),
    )

    if config.get("anomaly", {}).get("enabled", True):
        windows["anomaly"] = score_anomalies(
            windows, contamination=float(config.get("anomaly", {}).get("contamination", 0.08))
        )
        windows = apply_anomaly_labels(windows)
    else:
        windows["anomaly"] = False

    loaded = load_model(out_dir)
    if loaded is not None:
        model, encoder = loaded
        windows = windows.join(predict_model(model, encoder, windows))
    else:
        windows["ml_prediction"] = pd.NA
        windows["confidence"] = pd.NA

    sources = rollup_sources(windows)
    alerts = build_alerts(windows)

    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    windows.to_csv(output / "window_detections.csv", index=False)
    sources.to_csv(output / "source_summary.csv", index=False)
    alerts.to_csv(output / "alerts.csv", index=False)
    alerts.to_csv(output / "dashboard_data.csv", index=False)
    database = Path(config.get("database", output / "jarvis_ids.db"))
    if output.resolve() != Path("artifacts").resolve():
        database = output / "jarvis_ids.db"
    replace_alerts(database, alerts, str(input_path), len(events))
    return {
        "events": events,
        "windows": windows,
        "sources": sources,
        "alerts": alerts,
    }
