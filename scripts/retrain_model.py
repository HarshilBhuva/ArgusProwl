import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from app.feature_engineering.tls_flow_extractor import FEATURE_COLUMNS

np.random.seed(42)
n_synthetic = 5000

# 1. Malicious C2 (Perfect fingerprint, low CV)
malicious = pd.DataFrame({
    "connection_count": np.random.randint(20, 100, n_synthetic),
    "avg_duration": np.zeros(n_synthetic),
    "stddev_duration": np.zeros(n_synthetic),
    "avg_orig_bytes": np.random.normal(150, 10, n_synthetic),
    "avg_resp_bytes": np.random.normal(450, 50, n_synthetic),
    "byte_ratio": np.random.normal(0.33, 0.05, n_synthetic),
    "delta_t_mean": np.random.uniform(5.0, 60.0, n_synthetic),
    "has_sni": np.zeros(n_synthetic),
    "is_tls13": np.ones(n_synthetic),
    "sni_entropy": np.zeros(n_synthetic),
    "ja3_homogeneity": np.ones(n_synthetic),
    "label": np.ones(n_synthetic) # 1 = Malicious
})

# Expand malicious CV to cover realistic physical network/OS noise floor (CV <= 0.25)
malicious["delta_t_cv"] = np.random.uniform(0.0, 0.25, n_synthetic)
malicious["delta_t_std"] = malicious["delta_t_cv"] * malicious["delta_t_mean"]

# 2. General Benign Traffic (Normal fingerprint, high CV)
benign_general = malicious.copy()
benign_general["delta_t_cv"] = np.random.uniform(0.8, 2.5, n_synthetic)
benign_general["delta_t_std"] = benign_general["delta_t_cv"] * benign_general["delta_t_mean"]
benign_general["has_sni"] = np.ones(n_synthetic)
benign_general["ja3_homogeneity"] = np.random.uniform(0.1, 0.4, n_synthetic)
benign_general["label"] = np.zeros(n_synthetic)

# 3. C2-Like Benign Traffic (C2 fingerprint, overlapping CV)
# This FORCES the model to use CV to differentiate!
benign_c2_like = malicious.copy()
benign_c2_like["delta_t_cv"] = np.random.uniform(0.2, 1.5, n_synthetic)
benign_c2_like["delta_t_std"] = benign_c2_like["delta_t_cv"] * benign_c2_like["delta_t_mean"]
# Keep has_sni=0 and ja3_homogeneity=1.0 just like malicious
benign_c2_like["label"] = np.zeros(n_synthetic)

# Combine
df_combined = pd.concat([malicious, benign_general, benign_c2_like])

X_train = df_combined[list(FEATURE_COLUMNS)]
y_train = df_combined["label"]

# Train model
rf = RandomForestClassifier(n_estimators=250, max_depth=None, min_samples_leaf=5, random_state=42)
rf.fit(X_train, y_train)

joblib.dump(rf, "models/c2_tls_detector.joblib")
print("[+] Retrained model saved to models/c2_tls_detector.joblib")
