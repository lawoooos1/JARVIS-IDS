from pathlib import Path
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pandas as pd

from jarvis_ids.anomaly import score_anomalies
from jarvis_ids.features import window_features
from jarvis_ids.rules import classify_features
from jarvis_ids.watch import LiveMonitor, MAX_EVENT_BYTES, _read_event_request, serve_watch


def test_live_monitor_appends_website_events(tmp_path: Path):
    config = {
        "watch": {
            "events_file": str(tmp_path / "live.csv"),
            "site_host": "example.test",
        }
    }
    monitor = LiveMonitor(config, out_dir=tmp_path / "artifacts")
    monitor.append_event({"src_ip": "203.0.113.9", "path": "/login", "status": 401, "bytes": 120})
    frame = pd.read_csv(tmp_path / "live.csv")
    assert len(frame) == 1
    assert frame.loc[0, "http_path"] == "/login"
    assert int(frame.loc[0, "http_status"]) == 401


def test_live_monitor_rejects_non_object_payload(tmp_path: Path):
    monitor = LiveMonitor({"watch": {"events_file": str(tmp_path / "live.csv")}})
    try:
        monitor.append_event(["not", "an", "object"])
    except ValueError as exc:
        assert "JSON object" in str(exc)
    else:
        raise AssertionError("non-object payload should be rejected")


def test_watch_rejects_remote_bind_without_token(tmp_path: Path, monkeypatch):
    import jarvis_ids.watch as watch_module

    monkeypatch.setattr(watch_module, "load_config", lambda _: {
        "watch": {"host": "0.0.0.0", "events_file": str(tmp_path / "events.csv")}
    })
    try:
        serve_watch(out_dir=str(tmp_path / "artifacts"))
    except ValueError as exc:
        assert "token is required" in str(exc)
    else:
        raise AssertionError("remote bind without token should be rejected")


def test_watch_http_rejects_invalid_and_oversized_requests(tmp_path: Path):
    monitor = LiveMonitor({"watch": {"events_file": str(tmp_path / "events.csv")}})

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass
        def _send(self, code, payload):
            body = json.dumps(payload).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def do_POST(self):
            status, response = _read_event_request(self, monitor, "secret")
            self._send(status, response)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{server.server_port}/event"
        for body, expected, token in ((b"[]", 400, "secret"), (b"x" * (MAX_EVENT_BYTES + 1), 413, "secret"), (b"{}", 401, "wrong")):
            request = Request(url, data=body, headers={"Content-Length": str(len(body)), "X-Jarvis-Token": token}, method="POST")
            try:
                urlopen(request, timeout=2)
            except HTTPError as exc:
                assert exc.code == expected
            else:
                raise AssertionError(f"expected HTTP {expected}")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_web_scan_rule():
    rows = []
    for i in range(10):
        rows.append(
            {
                "timestamp": f"2026-12-01 08:00:{i:02d}",
                "src_ip": "203.0.113.20",
                "dst_ip": "website",
                "port": 443,
                "bytes": 200,
                "protocol": "http",
                "packets": 1,
                "duration_ms": 20,
                "http_path": f"/page-{i}",
                "http_status": 404,
                "label": "normal",
            }
        )
    frame = pd.DataFrame(rows)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    detections = classify_features(window_features(frame), timed=True)
    assert detections.iloc[0]["attack_type"] == "web_scan"


def test_anomaly_waits_for_a_baseline():
    rows = []
    for i in range(3):
        rows.append(
            {
                "timestamp": f"2026-12-01 08:00:{i:02d}",
                "src_ip": f"203.0.113.{i}",
                "dst_ip": "website",
                "port": 443,
                "bytes": 200,
                "protocol": "http",
                "packets": 1,
                "duration_ms": 20,
                "http_path": "/",
                "http_status": 200,
            }
        )
    frame = pd.DataFrame(rows)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    flags = score_anomalies(window_features(frame))
    assert not flags.any()
