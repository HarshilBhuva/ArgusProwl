#!/usr/bin/env python
"""Diagnose probability quantization in the Random Forest TLS C2 detector model.

Sweeps delta_t_cv while holding all other features constant and prints
P(C2) at each step.  A healthy model should produce a smooth, monotonically
decreasing gradient; quantized plateaux indicate the model never saw
continuous CV variation during training.
"""

import joblib
import pandas as pd

MODEL_PATH = "tls_c2_detector_model.pkl"

BASE_FEATURES = {
    "connection_count": 40,
    "avg_duration": 0.0,
    "stddev_duration": 0.0,
    "avg_orig_bytes": 150.0,
    "avg_resp_bytes": 450.0,
    "byte_ratio": 0.33,
    "delta_t_mean": 15.0,
    "has_sni": 0,
    "is_tls13": 1,
    "sni_entropy": 0.0,
    "ja3_homogeneity": 1.0,
}

CV_SWEEP = [0.0, 0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.8, 1.0, 1.5, 2.0]


def main():
    model = joblib.load(MODEL_PATH)

    rows = []
    for cv in CV_SWEEP:
        row = dict(BASE_FEATURES)
        row["delta_t_cv"] = cv
        row["delta_t_std"] = cv * row["delta_t_mean"]
        rows.append(row)

    df = pd.DataFrame(rows)
    df = df[model.feature_names_in_]

    probas = model.predict_proba(df)[:, 1]

    print("=== Probability Quantization Diagnostic ===")
    for cv, proba in zip(CV_SWEEP, probas):
        print(f"CV={cv:.2f}  P(C2)={proba:.4f}")


if __name__ == "__main__":
    main()
