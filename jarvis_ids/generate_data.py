from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

from jarvis_ids.pcap import write_pcap

RNG = np.random.default_rng(42)
START = pd.Timestamp("2026-12-01 08:00:00")


def _row(ts, src, dst, protocol, port, nbytes, packets, duration_ms, label):
    return {
        "timestamp": ts,
        "src_ip": src,
        "dst_ip": dst,
        "protocol": protocol,
        "port": port,
        "bytes": int(nbytes),
        "packets": int(packets),
        "duration_ms": int(duration_ms),
        "label": label,
    }


def _normal_host(host_id: int) -> list[dict]:
    src = f"10.10.1.{host_id}"
    rows = []
    ts = START + pd.Timedelta(minutes=int(RNG.integers(0, 40)))
    destinations = [f"203.0.113.{int(RNG.integers(10, 40))}" for _ in range(3)]
    ports = [80, 443, 53, 123]
    event_count = int(RNG.integers(14, 24))
    for _ in range(event_count):
        ts = ts + pd.Timedelta(seconds=int(RNG.integers(20, 180)))
        rows.append(
            _row(
                ts,
                src,
                destinations[int(RNG.integers(0, len(destinations)))],
                "tcp" if RNG.random() > 0.25 else "udp",
                ports[int(RNG.integers(0, len(ports)))],
                int(RNG.integers(350, 2200)),
                int(RNG.integers(3, 14)),
                int(RNG.integers(40, 500)),
                "normal",
            )
        )
    return rows


def _burst(src, label, count, dests, ports, byte_range, gap_seconds, start_offset_min):
    rows = []
    ts = START + pd.Timedelta(minutes=start_offset_min)
    for i in range(count):
        gap = gap_seconds if not isinstance(gap_seconds, tuple) else int(RNG.integers(*gap_seconds))
        ts = ts + pd.Timedelta(seconds=gap)
        dst = dests[i % len(dests)] if isinstance(dests, list) else dests
        port = ports[i % len(ports)] if isinstance(ports, list) else ports
        rows.append(
            _row(
                ts,
                src,
                dst,
                "tcp",
                port,
                int(RNG.integers(*byte_range)),
                int(RNG.integers(1, 6)),
                int(RNG.integers(10, 80)),
                label,
            )
        )
    return rows


def generate_events() -> pd.DataFrame:
    rows: list[dict] = []
    for host_id in range(1, 61):
        rows.extend(_normal_host(host_id))

    for i in range(12):
        rows.extend(
            _burst(
                f"10.10.2.{i+1}",
                "port_scan",
                10 if i < 9 else 5,
                "198.51.100.20",
                list(range(20, 30)),
                (70, 160),
                3,
                50 + i,
            )
        )
        rows.extend(
            _burst(
                f"10.10.3.{i+1}",
                "network_scan",
                10 if i < 9 else 3,
                [f"198.51.100.{30+j}" for j in range(10)],
                80,
                (70, 160),
                3,
                70 + i,
            )
        )
        rows.extend(
            _burst(
                f"10.10.4.{i+1}",
                "brute_force",
                10 if i < 9 else 4,
                "198.51.100.40",
                22,
                (600, 950),
                4,
                90 + i,
            )
        )
        beacon_gap = 30 if i < 9 else (20, 90)
        rows.extend(
            _burst(
                f"10.10.5.{i+1}",
                "beaconing",
                12,
                "198.51.100.50",
                443,
                (80, 150),
                beacon_gap,
                110 + i,
            )
        )
        rows.extend(
            _burst(
                f"10.10.6.{i+1}",
                "data_exfiltration",
                8 if i < 9 else 3,
                "198.51.100.60",
                443,
                (8500, 12000) if i < 9 else (2000, 4000),
                8,
                130 + i,
            )
        )

    events = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    events["timestamp"] = pd.to_datetime(events["timestamp"])
    return events


def write_dataset(path: str | Path, pcap_path: str | Path | None = None) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    events = generate_events()
    csv_events = events.copy()
    csv_events["timestamp"] = csv_events["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    csv_events.to_csv(output, index=False)
    if pcap_path:
        write_pcap(events, pcap_path)
    return output


if __name__ == "__main__":
    write_dataset(Path("data/network_events.csv"), Path("data/sample.pcap"))
