from pathlib import Path

import pandas as pd

from jarvis_ids.ingest import has_labels, has_timestamps, load_events


def test_load_legacy_csv(tmp_path: Path):
    path = tmp_path / "legacy.csv"
    pd.DataFrame(
        {
            "src_ip": ["10.0.0.1"],
            "dst_ip": ["10.0.0.2"],
            "port": [443],
            "bytes": [120],
        }
    ).to_csv(path, index=False)

    events = load_events(path)
    assert list(events.columns)[:4] == ["src_ip", "dst_ip", "port", "bytes"]
    assert not has_timestamps(events)
    assert not has_labels(events)
    assert events.loc[0, "protocol"] == "unknown"


def test_load_tab_separated(tmp_path: Path):
    path = tmp_path / "events.csv"
    path.write_text("src_ip\tdst_ip\tport\tbytes\n10.0.0.1\t10.0.0.2\t22\t800\n", encoding="utf-8")
    events = load_events(path)
    assert events.loc[0, "port"] == 22
