from __future__ import annotations

import pandas as pd
from sklearn.ensemble import IsolationForest

from jarvis_ids.features import FEATURE_COLUMNS


def score_anomalies(windows: pd.DataFrame, contamination: float = 0.08) -> pd.Series:
    if windows.empty:
        return pd.Series(dtype=bool)
    matrix = windows[FEATURE_COLUMNS].fillna(0)
    model = IsolationForest(
        n_estimators=100,
        contamination=min(max(contamination, 0.01), 0.4),
        random_state=42,
    )
    labels = model.fit_predict(matrix)
    return pd.Series(labels == -1, index=windows.index)
