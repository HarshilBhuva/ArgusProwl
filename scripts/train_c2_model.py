"""Train a binary classifier for TLS 1.3 / ECH C2 beacon detection.

Generates a synthetic feature set shaped exactly like the output of
``TLSFlowFeatureExtractor`` so the training pipeline can be exercised before
any lab traffic has been captured, then fits a RandomForestClassifier and
writes it to ``models/c2_tls_detector.joblib``.

Run from the repository root:
    .venv/bin/python scripts/train_c2_model.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from joblib import dump
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

# Allow `python scripts/train_c2_model.py` without an editable install.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.feature_engineering.tls_flow_extractor import FEATURE_COLUMNS  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = REPO_ROOT / "models" / "c2_tls_detector.joblib"

# Reproducible synthetic data and a deterministic forest.
RANDOM_SEED = 42
SAMPLES_PER_CLASS = 1000

# Labels written into the training frame and expected by the detector.
BENIGN = 0
C2_BEACON = 1


def generate_synthetic_c2_dataset(
    samples_per_class: int = SAMPLES_PER_CLASS,
    seed: int = RANDOM_SEED,
) -> pd.DataFrame:
    """Build a labeled frame contrasting beacon regularity with browsing noise.

    C2 beacons are drawn with tightly clustered inter-arrival times (low
    ``delta_t_cv``), small symmetric byte counts, TLS 1.3 and no visible SNI.
    Benign TLS browsing gets irregular, high-variance inter-arrival times,
    response-heavy byte ratios, a mix of TLS versions and a present SNI.

    Args:
        samples_per_class: Rows generated for each label.
        seed: RNG seed so repeated runs produce the same dataset.

    Returns:
        DataFrame of ``FEATURE_COLUMNS`` plus an integer ``label`` column.

    Raises:
        ValueError: If ``samples_per_class`` is not positive.
    """
    if samples_per_class <= 0:
        raise ValueError(f"samples_per_class must be positive, got {samples_per_class}")

    rng = np.random.default_rng(seed)
    beacon = _beacon_rows(rng, samples_per_class)
    benign = _benign_rows(rng, samples_per_class)

    frame = pd.concat([beacon, benign], ignore_index=True)
    return frame.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def _beacon_rows(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Synthetic C2 beacons: periodic, low-volume, TLS 1.3, SNI hidden (ECH)."""
    avg_orig = rng.normal(400.0, 40.0, count).clip(min=1.0)
    avg_resp = rng.normal(350.0, 40.0, count).clip(min=1.0)
    delta_mean = rng.normal(60.0, 5.0, count).clip(min=1.0)
    delta_std = rng.uniform(0.2, 2.0, count)

    return pd.DataFrame(
        {
            "connection_count": rng.integers(20, 120, count),
            "avg_duration": rng.normal(0.4, 0.05, count).clip(min=0.0),
            "stddev_duration": rng.uniform(0.0, 0.1, count),
            "avg_orig_bytes": avg_orig,
            "avg_resp_bytes": avg_resp,
            "byte_ratio": avg_orig / (avg_resp + 1.0),
            "delta_t_mean": delta_mean,
            "delta_t_std": delta_std,
            "delta_t_cv": delta_std / delta_mean,
            "has_sni": np.zeros(count, dtype=int),
            "is_tls13": np.ones(count, dtype=int),
            "label": C2_BEACON,
        }
    )


def _benign_rows(rng: np.random.Generator, count: int) -> pd.DataFrame:
    """Synthetic benign TLS: bursty timing, response-heavy, visible SNI."""
    avg_orig = rng.normal(2_000.0, 600.0, count).clip(min=1.0)
    avg_resp = rng.normal(80_000.0, 30_000.0, count).clip(min=1.0)
    delta_mean = rng.uniform(2.0, 600.0, count)
    delta_std = delta_mean * rng.uniform(0.6, 2.5, count)

    return pd.DataFrame(
        {
            "connection_count": rng.integers(1, 40, count),
            "avg_duration": rng.normal(8.0, 4.0, count).clip(min=0.0),
            "stddev_duration": rng.uniform(1.0, 20.0, count),
            "avg_orig_bytes": avg_orig,
            "avg_resp_bytes": avg_resp,
            "byte_ratio": avg_orig / (avg_resp + 1.0),
            "delta_t_mean": delta_mean,
            "delta_t_std": delta_std,
            "delta_t_cv": delta_std / delta_mean,
            "has_sni": np.ones(count, dtype=int),
            "is_tls13": rng.integers(0, 2, count),
            "label": BENIGN,
        }
    )


def train(dataset: pd.DataFrame) -> RandomForestClassifier:
    """Fit a RandomForestClassifier and print hold-out evaluation metrics.

    Reports accuracy, precision, recall, F1 (positive class = C2 beacon) and
    the confusion matrix for a stratified 20% hold-out split.

    Args:
        dataset: Output of :func:`generate_synthetic_c2_dataset`.

    Returns:
        The classifier fitted on the full dataset after evaluation.
    """
    features = dataset.loc[:, list(FEATURE_COLUMNS)]
    labels = dataset["label"].to_numpy()

    train_x, test_x, train_y, test_y = train_test_split(
        features,
        labels,
        test_size=0.2,
        stratify=labels,
        random_state=RANDOM_SEED,
    )

    holdout_model = RandomForestClassifier(
        n_estimators=200,
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    holdout_model.fit(train_x, train_y)
    predictions = holdout_model.predict(test_x)

    print("Hold-out evaluation (20% stratified split, positive class = C2 beacon)")
    print(f"Accuracy:  {accuracy_score(test_y, predictions):.4f}")
    print(f"Precision: {precision_score(test_y, predictions, zero_division=0):.4f}")
    print(f"Recall:    {recall_score(test_y, predictions, zero_division=0):.4f}")
    print(f"F1-Score:  {f1_score(test_y, predictions, zero_division=0):.4f}")
    print("Confusion matrix [[TN, FP], [FN, TP]]:")
    print(confusion_matrix(test_y, predictions))
    print(classification_report(test_y, predictions, target_names=["benign", "c2_beacon"], zero_division=0))

    final_model = RandomForestClassifier(
        n_estimators=200,
        random_state=RANDOM_SEED,
        n_jobs=-1,
    )
    final_model.fit(features, labels)
    return final_model


def main() -> None:
    """Generate synthetic data, train, and persist the model artifact."""
    dataset = generate_synthetic_c2_dataset()
    model = train(dataset)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    dump(model, MODEL_PATH)
    print(f"Saved model to {MODEL_PATH}")


if __name__ == "__main__":
    main()
