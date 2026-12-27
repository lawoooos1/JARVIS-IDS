# JARVIS-IDS

## Intelligent Network Intrusion Detection System

JARVIS-IDS is a Python behavior-based network intrusion detection prototype. It analyzes timestamped network events, scores source behavior in time windows, classifies likely attack patterns, and writes explainable alerts for triage.

The project answers three questions:

**What looks suspicious? What type of attack might it represent? And why was it flagged?**

## What it does

1. Loads CSV events with timestamps, protocol, ports, bytes, packets, and duration.
2. Builds 5-minute behavioral features for each source IP.
3. Applies detection rules for port scan, network scan, brute force, beaconing, and data exfiltration.
4. Uses an XGBoost model as a second opinion, trained on independent labels.
5. Writes deduplicated alerts with evidence, severity, and a recommended action.
6. Evaluates rules and the model on held-out source hosts.

## Dataset

The primary dataset is [`data/network_events.csv`](data/network_events.csv). It is a generated lab dataset with independent labels. It is useful for pipeline testing, not as proof of production detection performance.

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
| `label` | Independent scenario label used only for evaluation |

The original 4-column sample is kept as [`data/legacy_network_events.csv`](data/legacy_network_events.csv). The loader still accepts that older format, but beaconing then falls back to repeated small connections because intervals cannot be measured.

Regenerate the labeled dataset with:

```bash
python -m jarvis_ids.generate_data
```

## Detection

Rules run on each source and 5-minute window:

| Attack Type | Detection Concept |
| --- | --- |
| `port_scan` | Many unique ports, few destinations, small transfers |
| `network_scan` | Many unique destinations, few ports, small transfers |
| `brute_force` | Repeated larger transfers to one destination and port |
| `beaconing` | Repeated small connections with regular intervals |
| `data_exfiltration` | Large transfers and high total bytes to few destinations |
| `normal` | Activity that does not match the current rules |

Each alert includes the counts that triggered the rule, for example unique ports, destination spread, or interval regularity.

## Evaluation

Evaluation splits by `src_ip`, so the same host cannot appear in both train and test. Labels come from the dataset, not from the detector.

The current generated dataset is intentionally separable, so high scores show that the pipeline recovers the lab scenarios. They do not show production IDS performance on real networks.

Results are written to `artifacts/evaluation.json`.

## How to run

```bash
python -m pip install -r requirements.txt
python -m jarvis_ids evaluate --input data/network_events.csv --out artifacts
python -m jarvis_ids detect --input data/network_events.csv --out artifacts
streamlit run dashboard/app.py
```

The notebook [`JARVIS-IDS.ipynb`](JARVIS-IDS.ipynb) calls the same pipeline.

```bash
jupyter notebook JARVIS-IDS.ipynb
```

Run tests with:

```bash
python -m pytest
```

## Project structure

```text
JARVIS-IDS/
├── jarvis_ids/              Detection package and CLI
├── dashboard/app.py         Streamlit alert dashboard
├── data/                    Labeled and legacy datasets
├── tests/                   Pipeline and rule tests
├── JARVIS-IDS.ipynb         Notebook demo
├── requirements.txt
├── LICENSE
└── README.md
```

After a run, `artifacts/` contains alerts, detections, the trained model, and evaluation output. That folder is gitignored.

## Limitations

- The primary dataset is synthetic.
- There is no live packet capture or payload inspection.
- Thresholds are tuned for the lab scenarios and still need validation on real telemetry.
- The model is a second opinion, not a replacement for the rules.

## Status

JARVIS-IDS is a finished prototype for replay-based detection, explainable alerts, host-level evaluation, and local dashboard triage.
