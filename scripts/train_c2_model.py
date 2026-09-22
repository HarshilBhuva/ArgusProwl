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
SAMPLES_PER_CLASS = 3000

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
    """Synthetic C2 beacons: periodic with real-world jitter, near-zero bytes, no SNI.

    Real beacons exhibit high inter-arrival CV (network jitter, OS scheduling)
    and negligible payload (heartbeat-style probes), unlike the idealised
    low-CV synthetic data that caused the model to miss actual traffic.
    """
    # Real beacons: low outbound bytes, tiny/no response, irregular timing
    avg_orig = rng.normal(128.0, 32.0, count).clip(min=1.0)
    avg_resp = rng.normal(64.0, 16.0, count).clip(min=0.0)
    # delta_t_mean ~5-120s depending on C2 profile; high CV from real jitter
    delta_mean = rng.uniform(5.0, 120.0, count)
    delta_std = delta_mean * rng.uniform(0.3, 8.0, count)  # CV range 0.3–8.0

    return pd.DataFrame(
        {
            "connection_count": rng.integers(10, 200, count),
            "avg_duration": rng.normal(0.3, 0.05, count).clip(min=0.0),
            "stddev_duration": rng.uniform(0.0, 0.15, count),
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
    """Synthetic benign TLS: realistic variance matching real network environment.

    Real benign traffic includes:
    - Many single-connection TLS 1.3 sessions (CDN, APIs, cloud services)
    - Some with no SNI (internal services, some cloud endpoints)
    - Varied duration stddev (some fast, some slow)
    - connection_count concentrated at 1-5 with a long tail
    """
    # Connection count: mostly 1-5 (60%), some 6-20 (30%), rare 21-50 (10%)
    cc_rand = rng.random(count)
    connection_count = np.where(
        cc_rand < 0.60, rng.integers(1, 6, count),
        np.where(cc_rand < 0.90, rng.integers(6, 21, count), rng.integers(21, 51, count))
    )

    # Duration: mix of fast and slow sessions, with realistic stddev
    avg_duration = rng.normal(5.0, 5.0, count).clip(min=0.1)
    stddev_duration = np.where(
        connection_count > 1,
        rng.uniform(0.5, 15.0, count),  # multi-conn: some duration variation
        rng.uniform(0.0, 0.3, count),    # single-conn: near-zero stddev
    )

    # Bytes: most benign traffic is response-heavy, but some are symmetric
    is_high_resp = rng.random(count) < 0.7
    avg_orig = np.where(
        is_high_resp,
        rng.normal(2_000.0, 800.0, count).clip(min=10.0),
        rng.normal(500.0, 200.0, count).clip(min=10.0),
    )
    avg_resp = np.where(
        is_high_resp,
        rng.normal(80_000.0, 30_000.0, count).clip(min=100.0),
        rng.normal(5_000.0, 2_000.0, count).clip(min=10.0),
    )

    # Timing: irregular, wide range
    delta_mean = rng.uniform(1.0, 600.0, count)
    delta_std = delta_mean * rng.uniform(0.5, 2.5, count)

    # SNI: ~70% have SNI, ~30% don't (matches real environment)
    has_sni = (rng.random(count) < 0.70).astype(int)

    # TLS version: mostly TLS 1.3 (modern), some 1.2
    is_tls13 = (rng.random(count) < 0.85).astype(int)

    return pd.DataFrame(
        {
            "connection_count": connection_count,
            "avg_duration": avg_duration,
            "stddev_duration": stddev_duration,
            "avg_orig_bytes": avg_orig,
            "avg_resp_bytes": avg_resp,
            "byte_ratio": avg_orig / (avg_resp + 1.0),
            "delta_t_mean": delta_mean,
            "delta_t_std": delta_std,
            "delta_t_cv": delta_std / delta_mean,
            "has_sni": has_sni,
            "is_tls13": is_tls13,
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
