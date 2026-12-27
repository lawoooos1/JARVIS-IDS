from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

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
    ports = [80, 443, 53]
    for _ in range(int(RNG.integers(12, 20))):
        ts = ts + pd.Timedelta(seconds=int(RNG.integers(25, 160)))
        rows.append(
            _row(
                ts,
                src,
                destinations[int(RNG.integers(0, len(destinations)))],
                "tcp" if RNG.random() > 0.2 else "udp",
                ports[int(RNG.integers(0, len(ports)))],
                int(RNG.integers(400, 1800)),
                int(RNG.integers(3, 12)),
                int(RNG.integers(40, 400)),
                "normal",
            )
        )
    return rows


def _burst(src, label, count, dests, ports, byte_range, gap_seconds, start_offset_min):
    rows = []
    ts = START + pd.Timedelta(minutes=start_offset_min)
    for i in range(count):
        ts = ts + pd.Timedelta(seconds=gap_seconds if not isinstance(gap_seconds, tuple) else int(RNG.integers(*gap_seconds)))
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
    for host_id in range(1, 41):
        rows.extend(_normal_host(host_id))

    for i in range(10):
        rows.extend(
            _burst(
                f"10.10.2.{i+1}",
                "port_scan",
                10,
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
                10,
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
                10,
                "198.51.100.40",
                22,
                (600, 950),
                4,
                90 + i,
            )
        )
        rows.extend(
            _burst(
                f"10.10.5.{i+1}",
                "beaconing",
                12,
                "198.51.100.50",
                443,
                (80, 150),
                30,
                110 + i,
            )
        )
        rows.extend(
            _burst(
                f"10.10.6.{i+1}",
                "data_exfiltration",
                8,
                "198.51.100.60",
                443,
                (8500, 12000),
                8,
                130 + i,
            )
        )

    events = pd.DataFrame(rows).sort_values("timestamp").reset_index(drop=True)
    events["timestamp"] = events["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    return events


def write_dataset(path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    generate_events().to_csv(output, index=False)
    return output


if __name__ == "__main__":
    write_dataset(Path("data/network_events.csv"))
