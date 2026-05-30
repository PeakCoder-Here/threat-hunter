"""
Anomaly Detection Engine
=========================
Trains an Isolation Forest on network log features and scores
new records. Includes preprocessing pipeline with scaling.
"""
import numpy as np
import pandas as pd
import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import classification_report

from config import (
    FEATURE_COLUMNS, ANOMALY_CONTAMINATION,
    ANOMALY_THRESHOLD, MODEL_DIR,
)

MODEL_PATH = MODEL_DIR / "anomaly_pipeline.joblib"


class AnomalyDetector:
    """
    Wraps an Isolation Forest inside a sklearn Pipeline
    with StandardScaler for feature normalization.
    """

    def __init__(self):
        self.pipeline: Pipeline | None = None
        self.feature_cols = FEATURE_COLUMNS
        self.threshold = ANOMALY_THRESHOLD

    # ── Training ───────────────────────────────────────
    def train(self, df: pd.DataFrame, save: bool = True) -> dict:
        """
        Train on a DataFrame. Expects columns matching FEATURE_COLUMNS.
        Returns training metrics dictionary.
        """
        X = self._extract_features(df)

        self.pipeline = Pipeline([
            ("scaler", StandardScaler()),
            ("iforest", IsolationForest(
                n_estimators=200,
                max_samples="auto",
                contamination=ANOMALY_CONTAMINATION,
                max_features=1.0,
                random_state=42,
                n_jobs=-1,
            )),
        ])

        self.pipeline.fit(X)
        scores = self.pipeline.decision_function(X)

        metrics = {
            "n_samples": len(X),
            "n_features": len(self.feature_cols),
            "mean_score": float(np.mean(scores)),
            "std_score": float(np.std(scores)),
            "min_score": float(np.min(scores)),
            "max_score": float(np.max(scores)),
            "flagged_count": int(np.sum(scores < self.threshold)),
            "flagged_pct": float(np.mean(scores < self.threshold) * 100),
        }

        # If ground truth labels exist, compute classification report
        if "label" in df.columns:
            y_true = (df["label"].str.lower() != "normal").astype(int).values
            y_pred = (scores < self.threshold).astype(int)
            try:
                report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
                metrics["precision"] = report.get("1", {}).get("precision", 0)
                metrics["recall"] = report.get("1", {}).get("recall", 0)
                metrics["f1"] = report.get("1", {}).get("f1-score", 0)
            except Exception:
                pass

        if save:
            self.save()

        return metrics

    # ── Inference ──────────────────────────────────────
    def score(self, df: pd.DataFrame) -> np.ndarray:
        """
        Score a batch of logs. Returns array of anomaly scores.
        More negative = more anomalous.
        """
        if self.pipeline is None:
            self.load()
        X = self._extract_features(df)
        return self.pipeline.decision_function(X)

    def predict(self, df: pd.DataFrame) -> list[dict]:
        """
        Score and classify each log entry.
        Returns list of {score, is_anomaly, severity} dicts.
        """
        scores = self.score(df)
        results = []
        for s in scores:
            is_anomaly = s < self.threshold
            severity = self._score_to_severity(s) if is_anomaly else "normal"
            results.append({
                "score": float(s),
                "is_anomaly": bool(is_anomaly),
                "severity": severity,
            })
        return results

    # ── Persistence ────────────────────────────────────
    def save(self):
        joblib.dump(self.pipeline, MODEL_PATH)

    def load(self):
        if MODEL_PATH.exists():
            self.pipeline = joblib.load(MODEL_PATH)
        else:
            raise FileNotFoundError(
                f"No trained model at {MODEL_PATH}. Run training first."
            )

    @property
    def is_trained(self) -> bool:
        return MODEL_PATH.exists()

    # ── Helpers ────────────────────────────────────────
    def _extract_features(self, df: pd.DataFrame) -> np.ndarray:
        """Extract and validate feature matrix from DataFrame."""
        missing = [c for c in self.feature_cols if c not in df.columns]
        if missing:
            raise ValueError(f"Missing feature columns: {missing}")

        X = df[self.feature_cols].copy()
        X = X.fillna(0).replace([np.inf, -np.inf], 0)
        return X.values

    @staticmethod
    def _score_to_severity(score: float) -> str:
        """Map anomaly score to human-readable severity."""
        if score < -0.5:
            return "critical"
        elif score < -0.4:
            return "high"
        elif score < -0.3:
            return "medium"
        else:
            return "low"


# Singleton for the application
detector = AnomalyDetector()
