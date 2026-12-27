from __future__ import annotations

from pathlib import Path

import pandas as pd

from jarvis_ids.pcap import write_pcap


def capture_live(seconds: int, out_pcap: str | Path, iface: str | None = None) -> Path:
    try:
        from scapy.all import IP, TCP, UDP, sniff, wrpcap
    except ImportError as exc:
        raise RuntimeError("Live capture requires scapy. Install it with pip install scapy.") from exc

    packets = sniff(timeout=seconds, iface=iface, store=True)
    output = Path(out_pcap)
    output.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output), packets)
    return output


def events_from_capture(pcap_path: str | Path) -> pd.DataFrame:
    from jarvis_ids.pcap import read_pcap

    return read_pcap(pcap_path)


def write_sample_pcap(events: pd.DataFrame, path: str | Path) -> Path:
    timed = events.copy()
    if "timestamp" not in timed.columns:
        raise ValueError("Sample PCAP generation requires timestamps")
    return write_pcap(timed, path)
