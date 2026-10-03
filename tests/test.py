import joblib
import numpy as np
import pandas as pd

model = joblib.load("models/c2_tls_detector.joblib")
cols = list(model.feature_names_in_)

base = {
    "connection_count": 40, "avg_duration": 0.0, "stddev_duration": 0.0,
    "avg_orig_bytes": 150, "avg_resp_bytes": 450, "byte_ratio": 0.33,
    "has_sni": 0, "is_tls13": 1, "sni_entropy": 0.0, "ja3_homogeneity": 1.0,
}

print(f"{'interval':>8} {'cv':>6} {'std':>8} {'P(C2)':>8}")
for interval in [5, 15, 30]:
    for cv in [0.0, 0.05, 0.10, 0.20, 0.30, 0.50]:
        f = base.copy()
        f["delta_t_mean"] = interval
        f["delta_t_cv"] = cv
        f["delta_t_std"] = cv * interval
        X = pd.DataFrame([[f[c] for c in cols]], columns=cols)
        proba = model.predict_proba(X)[0][1]
        print(f"{interval:>8} {cv:>6.2f} {f['delta_t_std']:>8.3f} {proba:>8.4f}")
