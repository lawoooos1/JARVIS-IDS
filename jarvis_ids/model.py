from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from xgboost import XGBClassifier

from jarvis_ids.features import FEATURE_COLUMNS

MODEL_FILE = "xgboost_model.pkl"
ENCODER_FILE = "label_encoder.pkl"


def _matrix(features: pd.DataFrame) -> pd.DataFrame:
    matrix = features[FEATURE_COLUMNS].copy()
    return matrix.fillna(0)


def train_model(features: pd.DataFrame, labels: pd.Series) -> tuple[XGBClassifier, LabelEncoder]:
    encoder = LabelEncoder()
    encoded = encoder.fit_transform(labels)
    model = XGBClassifier(
        n_estimators=100,
        max_depth=6,
        learning_rate=0.1,
        objective="multi:softprob",
        eval_metric="mlogloss",
        n_jobs=1,
        random_state=42,
    )
    model.fit(_matrix(features), encoded)
    return model, encoder


def predict_model(
    model: XGBClassifier, encoder: LabelEncoder, features: pd.DataFrame
) -> pd.DataFrame:
    matrix = _matrix(features)
    probabilities = model.predict_proba(matrix)
    indices = probabilities.argmax(axis=1)
    return pd.DataFrame(
        {
            "ml_prediction": encoder.inverse_transform(indices),
            "confidence": (probabilities.max(axis=1) * 100).round(2),
        },
        index=features.index,
    )


def save_model(model: XGBClassifier, encoder: LabelEncoder, out_dir: str | Path) -> None:
    path = Path(out_dir)
    path.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, path / MODEL_FILE)
    joblib.dump(encoder, path / ENCODER_FILE)


def load_model(out_dir: str | Path) -> tuple[XGBClassifier, LabelEncoder] | None:
    path = Path(out_dir)
    model_path = path / MODEL_FILE
    encoder_path = path / ENCODER_FILE
    if not model_path.exists() or not encoder_path.exists():
        return None
    return joblib.load(model_path), joblib.load(encoder_path)
