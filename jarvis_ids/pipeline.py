from __future__ import annotations

from pathlib import Path

import pandas as pd

from jarvis_ids.alerts import build_alerts
from jarvis_ids.features import window_features
from jarvis_ids.ingest import has_timestamps, load_events
from jarvis_ids.model import load_model, predict_model
from jarvis_ids.rules import classify_features, rollup_sources


def detect_events(input_path: str | Path, out_dir: str | Path) -> dict[str, pd.DataFrame]:
    events = load_events(input_path)
    timed = has_timestamps(events)
    windows = classify_features(window_features(events), timed=timed)

    loaded = load_model(out_dir)
    if loaded is not None:
        model, encoder = loaded
        predictions = predict_model(model, encoder, windows)
        windows = windows.join(predictions)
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
    return {
        "events": events,
        "windows": windows,
        "sources": sources,
        "alerts": alerts,
    }
