# JARVIS-IDS

JARVIS-IDS is a local intrusion detection system. It watches network captures and live website traffic, raises explainable alerts, and gives you a dashboard for triage.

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

The watcher listens on `http://127.0.0.1:8787/event`. The dashboard refreshes every 5 seconds.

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

Send events from the server. The watcher binds to localhost, so the site and JARVIS-IDS need to run on the same machine unless you change `watch.host` in [`config/default.json`](config/default.json) and set a `token`.

JARVIS-IDS looks for:

- `web_scan`: one visitor requesting many different paths
- `web_brute_force`: repeated `401` or `403` responses

## Capture live packets

This needs packet-capture support, such as Npcap on Windows:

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

The included dataset is lab traffic. Scores describe performance on that dataset.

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
