from __future__ import annotations

import argparse
import json
from pathlib import Path

from jarvis_ids.evaluate import evaluate_dataset
from jarvis_ids.pipeline import detect_events


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jarvis_ids",
        description="JARVIS-IDS behavior-based network intrusion detection",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    detect = sub.add_parser("detect", help="Run detection and write alerts")
    detect.add_argument("--input", default="data/network_events.csv")
    detect.add_argument("--out", default="artifacts")

    evaluate = sub.add_parser("evaluate", help="Evaluate rules and the model on held-out hosts")
    evaluate.add_argument("--input", default="data/network_events.csv")
    evaluate.add_argument("--out", default="artifacts")
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    if args.command == "detect":
        result = detect_events(args.input, args.out)
        print(f"Events:  {len(result['events'])}")
        print(f"Windows: {len(result['windows'])}")
        print(f"Alerts:  {len(result['alerts'])}")
        print(f"Wrote detection artifacts to {Path(args.out).resolve()}")
        return

    results = evaluate_dataset(args.input, args.out)
    print(json.dumps(
        {
            "hosts_test": results["hosts_test"],
            "rules_macro_f1": results["rules"]["macro_f1"],
            "rules_false_positive_rate": results["rules"]["false_positive_rate"],
            "model_macro_f1": results["model"]["macro_f1"],
            "model_false_positive_rate": results["model"]["false_positive_rate"],
        },
        indent=2,
    ))
    print(f"Wrote evaluation artifacts to {Path(args.out).resolve()}")
