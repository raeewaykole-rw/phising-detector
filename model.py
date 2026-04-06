import csv
import math
import pickle
from pathlib import Path
from typing import List

from app.ml.feature_extractor import feature_names


DATASET_PATH = Path("data/dataset.csv")
MODEL_PATH = Path("model.pkl")


class SimpleCentroidClassifier:
    """Small fallback classifier when scikit-learn is unavailable.

    We compute class centroids and predict the nearest centroid.
    """

    def __init__(self):
        self.pos_centroid: List[float] = []
        self.neg_centroid: List[float] = []

    def fit(self, X: List[List[float]], y: List[int]) -> None:
        pos = [x for x, label in zip(X, y) if label == 1]
        neg = [x for x, label in zip(X, y) if label == 0]

        if not pos or not neg:
            raise ValueError("Dataset must include both phishing (1) and benign (0) labels")

        self.pos_centroid = [sum(col) / len(col) for col in zip(*pos)]
        self.neg_centroid = [sum(col) / len(col) for col in zip(*neg)]

    def _distance(self, a: List[float], b: List[float]) -> float:
        return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))

    def predict_one(self, row: List[float]) -> int:
        d_pos = self._distance(row, self.pos_centroid)
        d_neg = self._distance(row, self.neg_centroid)
        return 1 if d_pos <= d_neg else 0


def _load_dataset(dataset_path: Path):
    with dataset_path.open("r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        rows = list(reader)

    expected = feature_names() + ["label"]
    missing = [col for col in expected if col not in (rows[0].keys() if rows else [])]
    if missing:
        raise ValueError(f"Dataset missing columns: {missing}")

    X = []
    y = []
    for row in rows:
        X.append([float(row[name]) for name in feature_names()])
        y.append(int(row["label"]))
    return X, y


def train_model(dataset_path: Path = DATASET_PATH, model_path: Path = MODEL_PATH) -> float:
    X, y = _load_dataset(dataset_path)

    # Try sklearn first for stronger baseline.
    try:
        import joblib
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.model_selection import train_test_split

        X_train, X_test, y_train, y_test = train_test_split(
            X,
            y,
            test_size=0.2,
            random_state=42,
            stratify=y,
        )

        model = RandomForestClassifier(n_estimators=200, random_state=42)
        model.fit(X_train, y_train)
        accuracy = float(model.score(X_test, y_test))
        joblib.dump(model, model_path)
        return accuracy
    except Exception:
        # Portable fallback path.
        split_at = max(1, int(len(X) * 0.8))
        X_train, y_train = X[:split_at], y[:split_at]
        X_test, y_test = X[split_at:], y[split_at:]

        model = SimpleCentroidClassifier()
        model.fit(X_train, y_train)

        correct = 0
        for row, label in zip(X_test, y_test):
            correct += int(model.predict_one(row) == label)
        accuracy = correct / max(len(X_test), 1)

        with model_path.open("wb") as f:
            pickle.dump(model, f)
        return float(accuracy)


def predict(features: list, model_path: Path = MODEL_PATH):
    try:
        import joblib

        model = joblib.load(model_path)
        return int(model.predict([features])[0])
    except Exception:
        with model_path.open("rb") as f:
            model = pickle.load(f)
        return int(model.predict_one([float(v) for v in features]))
