from pathlib import Path

import pandas as pd

from jarvis_ids.ingest import load_events
from jarvis_ids.pcap import read_pcap, write_pcap


def test_pcap_roundtrip(tmp_path: Path):
    events = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-01 08:00:00",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "protocol": "tcp",
                "port": 443,
                "bytes": 120,
            },
            {
                "timestamp": "2026-12-01 08:00:05",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.3",
                "protocol": "udp",
                "port": 53,
                "bytes": 80,
            },
        ]
    )
    path = write_pcap(events, tmp_path / "sample.pcap")
    parsed = read_pcap(path)
    assert len(parsed) == 2
    assert set(parsed["src_ip"]) == {"10.0.0.1"}
    loaded = load_events(path)
    assert list(loaded["port"]) == [443, 53]
