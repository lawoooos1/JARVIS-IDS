from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from jarvis_ids.config import load_config
from jarvis_ids.features import FEATURE_COLUMNS, source_features, window_features
from jarvis_ids.ingest import has_labels, has_timestamps, load_events
from jarvis_ids.model import compare_models, predict_model, save_model
from jarvis_ids.rules import classify_features, rollup_sources
from jarvis_ids.signatures import apply_allowlist


def host_split(sources: pd.DataFrame, test_size: float = 0.2, seed: int = 42):
    labels = sources["label"]
    stratify = labels if labels.value_counts().min() >= 2 else None
    train_hosts, test_hosts = train_test_split(
        sources["src_ip"],
        test_size=test_size,
        random_state=seed,
        stratify=stratify,
    )
    return set(train_hosts), set(test_hosts)


def _report(y_true: pd.Series, y_pred: pd.Series) -> dict:
    labels = sorted(set(y_true).union(set(y_pred)))
    report = classification_report(
        y_true, y_pred, labels=labels, output_dict=True, zero_division=0
    )
    matrix = confusion_matrix(y_true, y_pred, labels=labels)
    false_positives = int(((y_true == "normal") & (y_pred != "normal")).sum())
    normal_count = int((y_true == "normal").sum())
    return {
        "accuracy": float(report["accuracy"]),
        "macro_f1": float(report["macro avg"]["f1-score"]),
        "false_positive_rate": (false_positives / normal_count) if normal_count else 0.0,
        "support": int(len(y_true)),
        "labels": labels,
        "classification_report": report,
        "confusion_matrix": matrix.tolist(),
    }


def evaluate_dataset(
    input_path: str | Path,
    out_dir: str | Path,
    config_path: str | Path | None = None,
) -> dict:
    config = load_config(config_path)
    events = apply_allowlist(load_events(input_path), config.get("allowlist_src", []))
    if not has_labels(events):
        raise ValueError("Evaluation requires an independent label column")

    timed = has_timestamps(events)
    windows = classify_features(
        window_features(events, window=config.get("window", "5min")),
        timed=timed,
        config=config,
    )
    sources = rollup_sources(windows)
    source_labels = source_features(events)[["src_ip", "label"]]
    sources = sources.drop(columns=["label"], errors="ignore").merge(
        source_labels, on="src_ip", how="left"
    )

    train_hosts, test_hosts = host_split(sources)
    train = sources[sources["src_ip"].isin(train_hosts)].copy()
    test = sources[sources["src_ip"].isin(test_hosts)].copy()

    comparison = compare_models(train[FEATURE_COLUMNS], train["label"])
    model, encoder = comparison["model"], comparison["encoder"]
    ml = predict_model(model, encoder, test[FEATURE_COLUMNS])
    test = test.join(ml)

    results = {
        "input": str(input_path),
        "timed": bool(timed),
        "hosts_total": int(sources["src_ip"].nunique()),
        "hosts_train": int(len(train_hosts)),
        "hosts_test": int(len(test_hosts)),
        "split": "source_host",
        "rules": _report(test["label"], test["attack_type"]),
        "model": _report(test["label"], test["ml_prediction"]),
        "model_comparison": comparison["scores"],
        "selected_model": comparison["best_model"],
        "notes": [
            "Labels come from the dataset, not from the detector.",
            "Train and test hosts do not overlap.",
            "The selected model is chosen by validation macro F1 on training hosts.",
        ],
    }

    output = Path(out_dir)
    output.mkdir(parents=True, exist_ok=True)
    save_model(model, encoder, output)
    (output / "evaluation.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    test.to_csv(output / "evaluation_hosts.csv", index=False)
    return results
