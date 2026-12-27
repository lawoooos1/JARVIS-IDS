# JARVIS-IDS

JARVIS-IDS is a local IDS learning and triage project. It analyzes saved network captures and can monitor website request metadata sent by a server-side integration. It is not a production security control.

Use it to:

- Replay a CSV or PCAP and inspect detections
- Keep checking a website in real time
- Review, investigate, and close alerts

## Install

Python 3.10 or newer is required.

```bash
git clone https://github.com/lawoooos1/JARVIS-IDS.git
cd JARVIS-IDS
python -m pip install -e .
```

Run every command from the repository root.

## Try the included lab traffic

```bash
jarvis-ids run --input data/network_events.csv --out artifacts
jarvis-ids dashboard
```

Open [http://localhost:8501](http://localhost:8501). The lab file is labeled sample traffic for evaluation. It is not a live capture from your network.

Replay the sample PCAP:

```bash
jarvis-ids detect --input data/sample.pcap --out artifacts
```

## Watch a website in real time

Start the watcher and the dashboard in two terminals:

```bash
jarvis-ids watch
jarvis-ids dashboard
```

The watcher listens on `http://127.0.0.1:8787/event`. The dashboard refreshes every 5 seconds. Website monitoring means the website server sends request metadata; JARVIS-IDS does not inspect a remote website just from its URL.

Send a sample burst to confirm the connection:

```bash
python examples/simulate_website.py
```

Then connect the real site. From the website server, POST each request:

```bash
curl -X POST http://127.0.0.1:8787/event -H "Content-Type: application/json" -d "{\"src_ip\":\"203.0.113.10\",\"path\":\"/login\",\"method\":\"POST\",\"status\":401,\"bytes\":180}"
```

Ready-made hooks:

- Express: [`examples/express.js`](examples/express.js)
- PHP: [`examples/php-hook.php`](examples/php-hook.php)

Send events from the server. The watcher binds to localhost by default, so the site and JARVIS-IDS need to run on the same machine. A non-local bind is rejected unless `watch.token` is set. Use a private network and a strong token; this basic HTTP endpoint does not provide TLS. Do not expose it directly to the public internet.

JARVIS-IDS looks for:

- `web_scan`: one visitor requesting many different paths
- `web_brute_force`: repeated `401` or `403` responses

## Capture live packets

This captures for a fixed interval, then analyzes the saved PCAP; it is not an always-on sensor. It needs packet-capture support, such as Npcap on Windows:

```bash
jarvis-ids capture --seconds 30 --out artifacts
```

## Triage alerts

```bash
jarvis-ids alerts --status new
jarvis-ids update-alert ALERT-32526A29 --status investigating --notes "checking host"
```

Dashboard statuses are `new`, `investigating`, `false_positive`, and `closed`.

## Data

[`data/network_events.csv`](data/network_events.csv) is the labeled lab dataset. [`data/sample.pcap`](data/sample.pcap) is the same traffic exported as packets.

| Column | Meaning |
| --- | --- |
| `timestamp` | Event time |
| `src_ip` | Source host |
| `dst_ip` | Destination host |
| `protocol` | Transport protocol |
| `port` | Destination port |
| `bytes` | Bytes transferred |
| `packets` | Packet count |
| `duration_ms` | Flow duration |
| `http_path` | Website path, when the event came from a site |
| `http_method` | HTTP method |
| `http_status` | HTTP status code |
| `label` | Independent label used only for evaluation |

Regenerate the lab dataset and sample PCAP with:

```bash
python -m jarvis_ids.generate_data
```

## Detection

Rules run per source IP and time window. Thresholds live in [`config/default.json`](config/default.json).

| Attack type | Detection concept |
| --- | --- |
| `port_scan` | Many unique ports, few destinations, small transfers |
| `network_scan` | Many unique destinations, few ports, small transfers |
| `brute_force` | Repeated larger transfers to one destination and port |
| `beaconing` | Repeated small connections with regular intervals |
| `web_scan` | One visitor requesting many different website paths |
| `web_brute_force` | Repeated failed login or forbidden responses |
| `data_exfiltration` | Large transfers and high total bytes to few destinations |
| `anomaly` | Traffic that does not match a named rule but differs from the capture baseline |

Each alert includes the evidence that triggered it.

## Evaluation

```bash
jarvis-ids evaluate --input data/network_events.csv --out artifacts
```

Evaluation splits by `src_ip` so the same host cannot appear in both train and test. Labels come from the dataset, not from the detector. Results are written to `artifacts/evaluation.json`.

The included dataset is generated lab traffic. Scores describe performance on those scenarios and do not establish real-world detection rates. Thresholds need tuning and evaluation against traffic representative of the intended environment.

## Known limits

- Live website monitoring requires a server-side hook and sees only the metadata that hook sends.
- Packet capture is a finite capture followed by batch analysis.
- The watcher is a small local service, not a hardened internet-facing API. Keep it on loopback or a trusted private network.
- Detection rules and model scores are educational signals. Investigate alerts; do not use them as automatic proof of compromise.

## Project layout

```text
JARVIS-IDS/
├── jarvis_ids/           Detection engine, watcher, capture, CLI
├── dashboard/app.py      Alert triage dashboard
├── examples/             Website hooks and a sample traffic sender
├── config/default.json   Thresholds, allowlist, watcher settings
├── data/                 Lab CSV and sample PCAP
├── tests/                Engine and workflow tests
├── pyproject.toml
├── requirements.txt
├── LICENSE
└── README.md
```

## Tests

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

## License

MIT. See [LICENSE](LICENSE).
