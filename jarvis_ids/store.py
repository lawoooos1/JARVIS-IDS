from __future__ import annotations

import sqlite3
from pathlib import Path

import pandas as pd

STATUSES = ("new", "investigating", "false_positive", "closed")


def connect(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp TEXT,
            src_ip TEXT,
            attack_type TEXT,
            severity TEXT,
            confidence REAL,
            event_count INTEGER,
            unique_ports INTEGER,
            unique_dst INTEGER,
            bytes_sum INTEGER,
            evidence TEXT,
            recommended_action TEXT,
            ml_prediction TEXT,
            anomaly INTEGER,
            signature_hits TEXT,
            status TEXT,
            notes TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS runs (
            run_id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at TEXT DEFAULT CURRENT_TIMESTAMP,
            input_path TEXT,
            event_count INTEGER,
            alert_count INTEGER
        )
        """
    )
    conn.commit()
    return conn


def replace_alerts(db_path: str | Path, alerts: pd.DataFrame, input_path: str, event_count: int) -> None:
    conn = connect(db_path)
    existing = {
        row["alert_id"]: (row["status"], row["notes"])
        for row in conn.execute("SELECT alert_id, status, notes FROM alerts")
    }
    conn.execute("DELETE FROM alerts")
    for row in alerts.to_dict(orient="records"):
        status, notes = existing.get(row["alert_id"], ("new", ""))
        conn.execute(
            """
            INSERT INTO alerts (
                alert_id, timestamp, src_ip, attack_type, severity, confidence,
                event_count, unique_ports, unique_dst, bytes_sum, evidence,
                recommended_action, ml_prediction, anomaly, signature_hits, status, notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                row.get("alert_id"),
                str(row.get("timestamp") or ""),
                row.get("src_ip"),
                row.get("attack_type"),
                row.get("severity"),
                None if pd.isna(row.get("confidence")) else float(row.get("confidence")),
                int(row.get("event_count") or 0),
                int(row.get("unique_ports") or 0),
                int(row.get("unique_dst") or 0),
                int(row.get("bytes_sum") or 0),
                row.get("evidence"),
                row.get("recommended_action"),
                None if pd.isna(row.get("ml_prediction")) else row.get("ml_prediction"),
                int(bool(row.get("anomaly"))),
                row.get("signature_hits") or "",
                status,
                notes,
            ),
        )
    conn.execute(
        "INSERT INTO runs (input_path, event_count, alert_count) VALUES (?, ?, ?)",
        (str(input_path), int(event_count), int(len(alerts))),
    )
    conn.commit()
    conn.close()


def load_alerts(db_path: str | Path) -> pd.DataFrame:
    conn = connect(db_path)
    frame = pd.read_sql_query("SELECT * FROM alerts ORDER BY timestamp, alert_id", conn)
    conn.close()
    return frame


def update_alert(db_path: str | Path, alert_id: str, status: str, notes: str = "") -> None:
    if status not in STATUSES:
        raise ValueError(f"status must be one of {', '.join(STATUSES)}")
    conn = connect(db_path)
    conn.execute(
        "UPDATE alerts SET status = ?, notes = ? WHERE alert_id = ?",
        (status, notes, alert_id),
    )
    conn.commit()
    conn.close()
