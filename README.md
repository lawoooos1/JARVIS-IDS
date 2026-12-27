# JARVIS-IDS

JARVIS-IDS is a local network intrusion detection system. It ingests CSV or PCAP traffic, scores host behavior in time windows, raises explainable alerts, stores those alerts for triage, and evaluates detection on held-out hosts.

## Capabilities

- CSV and PCAP ingest
- Live capture to PCAP, then detection
- Allowlists and configurable thresholds
- Rule detection for port scan, network scan, brute force, beaconing, and data exfiltration
- Signature hits for suspicious ports
- Anomaly detection for traffic that does not match a named rule
- Model comparison across XGBoost, random forest, and logistic regression
- SQLite alert store with status workflow
- Streamlit triage dashboard
- Host-level evaluation against independent labels

## Quick start

```bash
python -m pip install -r requirements.txt
python -m jarvis_ids run --input data/network_events.csv --out artifacts
streamlit run dashboard/app.py
```

Replay the sample capture:

```bash
python -m jarvis_ids detect --input data/sample.pcap --out artifacts
```

Capture live traffic. This needs packet-capture support on the machine, such as Npcap on Windows:

```bash
python -m jarvis_ids capture --seconds 30 --out artifacts
```

## Alert triage

```bash
python -m jarvis_ids alerts --status new
python -m jarvis_ids update-alert ALERT-0001 --status investigating --notes "checking host"
```

Dashboard statuses are `new`, `investigating`, `false_positive`, and `closed`.

## Data

[`data/network_events.csv`](data/network_events.csv) is a labeled lab dataset used to train and evaluate the system. [`data/sample.pcap`](data/sample.pcap) is the same traffic exported as packets. [`data/legacy_network_events.csv`](data/legacy_network_events.csv) is the original 4-column sample.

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
| `label` | Independent label used only for evaluation |

Regenerate the lab dataset and sample PCAP with:

```bash
python -m jarvis_ids.generate_data
```

## Detection

Rules run per source IP and time window. Thresholds live in [`config/default.json`](config/default.json).

| Attack Type | Detection Concept |
| --- | --- |
| `port_scan` | Many unique ports, few destinations, small transfers |
| `network_scan` | Many unique destinations, few ports, small transfers |
| `brute_force` | Repeated larger transfers to one destination and port |
| `beaconing` | Repeated small connections with regular intervals |
| `data_exfiltration` | Large transfers and high total bytes to few destinations |
| `anomaly` | Traffic that does not match a named rule but differs from the capture baseline |

Each alert includes the evidence that triggered it.

## Evaluation

Evaluation splits by `src_ip` so the same host cannot appear in both train and test. Labels come from the dataset, not from the detector. Results are written to `artifacts/evaluation.json`.

The included dataset is lab traffic. Scores describe performance on that dataset. Real-network performance depends on the capture you run through the system.

## Project structure

```text
JARVIS-IDS/
├── jarvis_ids/           Detection engine, capture, storage, CLI
├── dashboard/app.py      Alert triage dashboard
├── config/default.json   Thresholds, allowlist, database path
├── data/                 Lab CSV, sample PCAP, legacy sample
├── tests/                Engine and workflow tests
├── JARVIS-IDS.ipynb      Notebook entry point
├── requirements.txt
├── LICENSE
└── README.md
```

## Tests

```bash
python -m pytest
```
