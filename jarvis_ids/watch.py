from __future__ import annotations

import csv
import json
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from jarvis_ids.config import load_config
from jarvis_ids.pipeline import detect_events

EVENT_FIELDS = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "port",
    "bytes",
    "packets",
    "duration_ms",
    "http_method",
    "http_path",
    "http_status",
]
MAX_EVENT_BYTES = 16 * 1024


class LiveMonitor:
    def __init__(self, config: dict, out_dir: str | Path = "artifacts"):
        self.config = config
        self.watch = config.get("watch", {})
        self.out_dir = Path(out_dir)
        self.events_file = Path(self.watch.get("events_file", "data/live_events.csv"))
        self.lock = threading.Lock()
        self.last_count = 0
        self.events_file.parent.mkdir(parents=True, exist_ok=True)
        if not self.events_file.exists():
            with self.events_file.open("w", newline="", encoding="utf-8") as handle:
                csv.DictWriter(handle, fieldnames=EVENT_FIELDS).writeheader()

    def append_event(self, payload: dict) -> dict:
        if not isinstance(payload, dict):
            raise ValueError("event payload must be a JSON object")
        event = {
            "timestamp": payload.get("timestamp")
            or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": str(payload.get("src_ip") or payload.get("ip") or "unknown"),
            "dst_ip": str(payload.get("dst_ip") or self.watch.get("site_host", "website")),
            "protocol": str(payload.get("protocol") or "http"),
            "port": int(payload.get("port") or 443),
            "bytes": int(payload.get("bytes") or 0),
            "packets": int(payload.get("packets") or 1),
            "duration_ms": int(payload.get("duration_ms") or 0),
            "http_method": str(payload.get("method") or payload.get("http_method") or "GET"),
            "http_path": str(payload.get("path") or payload.get("http_path") or "/"),
            "http_status": int(payload.get("status") or payload.get("http_status") or 200),
        }
        with self.lock:
            with self.events_file.open("a", newline="", encoding="utf-8") as handle:
                csv.DictWriter(handle, fieldnames=EVENT_FIELDS).writerow(event)
        return event

    def event_count(self) -> int:
        if not self.events_file.exists():
            return 0
        with self.events_file.open(encoding="utf-8") as handle:
            return max(sum(1 for _ in handle) - 1, 0)

    def analyze_if_needed(self) -> int | None:
        count = self.event_count()
        if count == 0 or count == self.last_count:
            return None
        with self.lock:
            result = detect_events(self.events_file, self.out_dir)
        self.last_count = count
        return len(result["alerts"])


def _authorized(handler: BaseHTTPRequestHandler, token: str) -> bool:
    if not token:
        return True
    return handler.headers.get("X-Jarvis-Token") == token


def _read_event_request(handler: BaseHTTPRequestHandler, monitor: LiveMonitor, token: str) -> tuple[int, dict]:
    if not _authorized(handler, token):
        return 401, {"error": "unauthorized"}
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        return 400, {"error": "invalid content length"}
    if length < 1:
        return 400, {"error": "request body is required"}
    if length > MAX_EVENT_BYTES:
        return 413, {"error": "event payload too large"}
    try:
        payload = json.loads(handler.rfile.read(length))
        event = monitor.append_event(payload)
    except (json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError, OverflowError):
        return 400, {"error": "invalid event payload"}
    return 202, {"accepted": True, "event": event}


def serve_watch(config_path: str | None = None, out_dir: str = "artifacts") -> None:
    config = load_config(config_path)
    watch = config.get("watch", {})
    monitor = LiveMonitor(config, out_dir=out_dir)
    token = str(watch.get("token") or "")
    host = str(watch.get("host", "127.0.0.1"))
    if host not in {"127.0.0.1", "localhost", "::1"} and not token:
        raise ValueError("watch.token is required when watch.host is not a loopback address")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _send(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"ok": True, "events": monitor.event_count()})
                return
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/event":
                self._send(404, {"error": "not found"})
                return
            status, response = _read_event_request(self, monitor, token)
            self._send(status, response)

    def loop():
        interval = float(watch.get("interval_seconds", 5))
        while True:
            try:
                alerts = monitor.analyze_if_needed()
                if alerts is not None:
                    print(f"Live check: {monitor.event_count()} events, {alerts} alerts")
            except Exception as exc:
                print(f"Live check failed: {exc}")
            time.sleep(interval)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    port = int(watch.get("port", 8787))
    server = ThreadingHTTPServer((host, port), Handler)
    print(f"JARVIS-IDS is watching. Send website events to http://{host}:{port}/event")
    print("Dashboard: streamlit run dashboard/app.py")
    server.serve_forever()
