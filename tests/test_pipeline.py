from pathlib import Path

from jarvis_ids.evaluate import evaluate_dataset
from jarvis_ids.generate_data import write_dataset
from jarvis_ids.pipeline import detect_events


def test_detect_and_evaluate_generated_dataset(tmp_path: Path):
    data_path = write_dataset(tmp_path / "events.csv", tmp_path / "events.pcap")
    artifacts = tmp_path / "artifacts"

    evaluation = evaluate_dataset(data_path, artifacts)
    assert evaluation["hosts_test"] > 0
    assert evaluation["split"] == "source_host"
    assert "model_comparison" in evaluation
    assert (artifacts / "evaluation.json").exists()

    detected = detect_events(data_path, artifacts)
    assert not detected["alerts"].empty
    assert (artifacts / "alerts.csv").exists()
    attack_types = set(detected["alerts"]["attack_type"])
    assert {"port_scan", "network_scan", "brute_force", "beaconing", "data_exfiltration"} <= attack_types

    pcap_detected = detect_events(tmp_path / "events.pcap", tmp_path / "pcap_artifacts")
    assert len(pcap_detected["events"]) > 0
