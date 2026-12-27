from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import LabelEncoder, StandardScaler
from xgboost import XGBClassifier

from jarvis_ids.features import FEATURE_COLUMNS

MODEL_FILE = "xgboost_model.pkl"
ENCODER_FILE = "label_encoder.pkl"


def _matrix(features: pd.DataFrame) -> pd.DataFrame:
    return features[FEATURE_COLUMNS].copy().fillna(0)


def _candidates() -> dict:
    return {
        "xgboost": XGBClassifier(
            n_estimators=100,
            max_depth=6,
            learning_rate=0.1,
            objective="multi:softprob",
            eval_metric="mlogloss",
            n_jobs=1,
            random_state=42,
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=200, random_state=42, n_jobs=1
        ),
        "logistic_regression": Pipeline(
            [
                ("scale", StandardScaler()),
                ("model", LogisticRegression(max_iter=1000)),
            ]
        ),
    }


def train_model(features: pd.DataFrame, labels: pd.Series) -> tuple[object, LabelEncoder]:
    encoder = LabelEncoder()
    encoded = encoder.fit_transform(labels)
    model = _candidates()["xgboost"]
    model.fit(_matrix(features), encoded)
    return model, encoder


def compare_models(features: pd.DataFrame, labels: pd.Series) -> dict:
    encoder = LabelEncoder()
    encoded = encoder.fit_transform(labels)
    matrix = _matrix(features)
    stratify = encoded if pd.Series(encoded).value_counts().min() >= 2 else None
    x_train, x_valid, y_train, y_valid = train_test_split(
        matrix, encoded, test_size=0.25, random_state=42, stratify=stratify
    )
    scores = {}
    fitted = {}
    for name, model in _candidates().items():
        model.fit(x_train, y_train)
        pred = model.predict(x_valid)
        scores[name] = float(f1_score(y_valid, pred, average="macro", zero_division=0))
        fitted[name] = model
    best_name = max(scores, key=scores.get)
    best = _candidates()[best_name]
    best.fit(matrix, encoded)
    return {"scores": scores, "best_model": best_name, "model": best, "encoder": encoder}


def predict_model(model, encoder: LabelEncoder, features: pd.DataFrame) -> pd.DataFrame:
    matrix = _matrix(features)
    if hasattr(model, "predict_proba"):
        probabilities = model.predict_proba(matrix)
        indices = probabilities.argmax(axis=1)
        confidence = (probabilities.max(axis=1) * 100).round(2)
    else:
        indices = model.predict(matrix)
        confidence = [None] * len(matrix)
    return pd.DataFrame(
        {
            "ml_prediction": encoder.inverse_transform(indices),
            "confidence": confidence,
        },
        index=features.index,
    )


def save_model(model, encoder: LabelEncoder, out_dir: str | Path) -> None:
    path = Path(out_dir)
    path.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path / MODEL_FILE)
    joblib.dump(encoder, path / ENCODER_FILE)


def load_model(out_dir: str | Path):
    path = Path(out_dir)
    model_path = path / MODEL_FILE
    encoder_path = path / ENCODER_FILE
    if not model_path.exists() or not encoder_path.exists():
        return None
    return joblib.load(model_path), joblib.load(encoder_path)
