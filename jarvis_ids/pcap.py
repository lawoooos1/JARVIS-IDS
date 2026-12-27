from __future__ import annotations

import socket
import struct
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

PCAP_GLOBAL = struct.Struct("<IHHIIII")
PCAP_PACKET = struct.Struct("<IIII")


def _mac(seed: int) -> bytes:
    return bytes([0x02, 0x00, 0x00, 0x00, (seed >> 8) & 0xFF, seed & 0xFF])


def _ipv4_header(src: str, dst: str, payload_len: int, protocol: int) -> bytes:
    total = 20 + payload_len
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total,
        0,
        0,
        64,
        protocol,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return header


def _tcp_header(sport: int, dport: int) -> bytes:
    return struct.pack("!HHIIHHHH", sport, dport, 0, 0, 0x5000, 8192, 0, 0)


def _udp_header(sport: int, dport: int, payload_len: int) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + payload_len, 0)


def write_pcap(events: pd.DataFrame, path: str | Path) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as handle:
        handle.write(PCAP_GLOBAL.pack(0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for index, row in events.iterrows():
            timestamp = pd.Timestamp(row["timestamp"]).to_pydatetime()
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            protocol = str(row.get("protocol", "tcp")).lower()
            payload_len = max(int(row["bytes"]) - 40, 0)
            payload = b"\x00" * min(payload_len, 256)
            sport = 40000 + (index % 20000)
            dport = int(row["port"])
            if protocol == "udp":
                transport = _udp_header(sport, dport, len(payload))
                proto_num = 17
            else:
                transport = _tcp_header(sport, dport)
                proto_num = 6
            packet = (
                _mac(1)
                + _mac(2)
                + b"\x08\x00"
                + _ipv4_header(str(row["src_ip"]), str(row["dst_ip"]), len(transport) + len(payload), proto_num)
                + transport
                + payload
            )
            ts = timestamp.timestamp()
            handle.write(
                PCAP_PACKET.pack(int(ts), int((ts % 1) * 1_000_000), len(packet), len(packet))
            )
            handle.write(packet)
    return output


def read_pcap(path: str | Path) -> pd.DataFrame:
    pcap_path = Path(path)
    data = pcap_path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"Invalid PCAP: {pcap_path}")
    magic = struct.unpack_from("<I", data, 0)[0]
    endian = "<" if magic in {0xA1B2C3D4, 0xA1B23C4D} else ">"
    offset = 24
    rows = []
    packet_struct = struct.Struct(endian + "IIII")
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _orig_len = packet_struct.unpack_from(data, offset)
        offset += 16
        packet = data[offset : offset + incl_len]
        offset += incl_len
        parsed = _parse_packet(packet, ts_sec, ts_usec)
        if parsed:
            rows.append(parsed)
    if not rows:
        raise ValueError(f"No IPv4 TCP/UDP packets found in {pcap_path}")
    return pd.DataFrame(rows)


def _parse_packet(packet: bytes, ts_sec: int, ts_usec: int) -> dict | None:
    if len(packet) < 34:
        return None
    ethertype = struct.unpack_from("!H", packet, 12)[0]
    ip_offset = 14
    if ethertype != 0x0800:
        if packet[0] >> 4 == 4:
            ip_offset = 0
        else:
            return None
    if len(packet) < ip_offset + 20:
        return None
    vihl = packet[ip_offset]
    if vihl >> 4 != 4:
        return None
    ihl = (vihl & 0x0F) * 4
    protocol = packet[ip_offset + 9]
    src = socket.inet_ntoa(packet[ip_offset + 12 : ip_offset + 16])
    dst = socket.inet_ntoa(packet[ip_offset + 16 : ip_offset + 20])
    transport = ip_offset + ihl
    if protocol == 6 and len(packet) >= transport + 4:
        port = struct.unpack_from("!H", packet, transport + 2)[0]
        proto_name = "tcp"
    elif protocol == 17 and len(packet) >= transport + 4:
        port = struct.unpack_from("!H", packet, transport + 2)[0]
        proto_name = "udp"
    else:
        return None
    timestamp = datetime.fromtimestamp(ts_sec + ts_usec / 1_000_000, tz=timezone.utc).replace(tzinfo=None)
    return {
        "timestamp": timestamp,
        "src_ip": src,
        "dst_ip": dst,
        "protocol": proto_name,
        "port": int(port),
        "bytes": int(len(packet)),
        "packets": 1,
        "duration_ms": 0,
        "label": pd.NA,
    }
