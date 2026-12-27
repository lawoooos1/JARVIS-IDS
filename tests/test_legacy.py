from pathlib import Path

from jarvis_ids.pipeline import detect_events


def test_legacy_csv_still_detects(tmp_path: Path):
    legacy = Path("data/legacy_network_events.csv")
    result = detect_events(legacy, tmp_path / "artifacts")
    assert len(result["events"]) > 0
    assert "attack_type" in result["windows"].columns
