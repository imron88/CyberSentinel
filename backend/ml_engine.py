"""
Isolation Forest ML engine — trains on log features and scores anomalies.
Model is persisted with joblib so it survives restarts.
"""
import os
import joblib
import numpy as np
from typing import List, Tuple, Dict, Any
from sklearn.ensemble import IsolationForest

MODEL_PATH = os.path.join(os.path.dirname(__file__), "model.joblib")
CONTAMINATION = 0.1   # expected fraction of anomalies


def _build_model() -> IsolationForest:
    return IsolationForest(
        n_estimators=200,
        contamination=CONTAMINATION,
        max_samples="auto",
        random_state=42,
        n_jobs=-1,
    )


def train(X: np.ndarray) -> IsolationForest:
    """Train a fresh IsolationForest on feature matrix X and save it."""
    if X.shape[0] < 10:
        raise ValueError(f"Need at least 10 samples to train, got {X.shape[0]}")
    model = _build_model()
    model.fit(X)
    joblib.dump(model, MODEL_PATH)
    print(f"[ml_engine] Trained on {X.shape[0]} samples, saved -> {MODEL_PATH}")
    return model


def load_or_train(X: np.ndarray) -> IsolationForest:
    """Load existing model or train a new one if none exists."""
    if os.path.exists(MODEL_PATH):
        try:
            model = joblib.load(MODEL_PATH)
            print(f"[ml_engine] Loaded model from {MODEL_PATH}")
            return model
        except Exception as e:
            print(f"[ml_engine] Failed to load model ({e}), retraining…")
    return train(X)


def score(model: IsolationForest, X: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """
    Returns:
        predictions : array of -1 (anomaly) or 1 (normal)
        scores      : raw anomaly scores (more negative = more anomalous)
    """
    if X.shape[0] == 0:
        return np.array([]), np.array([])
    predictions = model.predict(X)
    raw_scores = model.decision_function(X)
    return predictions, raw_scores


def retrain(X: np.ndarray) -> IsolationForest:
    """Force retrain even if model exists."""
    return train(X)
