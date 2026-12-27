"""Send sample website traffic to a running JARVIS-IDS watcher."""

from __future__ import annotations

import json
import urllib.request

WATCH_URL = "http://127.0.0.1:8787/event"


def send(payload: dict) -> None:
    request = urllib.request.Request(
        WATCH_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        response.read()


def main() -> None:
    for index in range(10):
        send(
            {
                "src_ip": "203.0.113.44",
                "path": f"/scan-{index}",
                "method": "GET",
                "status": 404,
                "bytes": 180,
            }
        )
    for _ in range(7):
        send(
            {
                "src_ip": "198.51.100.22",
                "path": "/login",
                "method": "POST",
                "status": 401,
                "bytes": 160,
            }
        )
    print("Sent sample website events to", WATCH_URL)


if __name__ == "__main__":
    main()
