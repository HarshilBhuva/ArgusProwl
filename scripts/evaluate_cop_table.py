#!/usr/bin/env python3
"""Synthetic CV sweep: model P(C2) across CV grid × intervals × C_op values.

Generates a C_op table (cost-of-operation) for detection at each interval/jitter
combination. C_op is defined as the operator's cost per missed beacon, which
depends on tasking latency and the probability that the next tasking window is
missed (i.e. 1 - P(detection)).

Usage:
    .venv/bin/python scripts/evaluate_cop_table.py
    .venv/bin/python scripts/evaluate_cop_table.py --intervals 5,15,30 --jitters 0.0,0.05,0.10,0.15,0.20,0.30,0.50 --c-op 1000
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import numpy as np
import pandas as pd

_MODEL = "models/c2_tls_detector.joblib"
_THRESHOLDS = (0.75, 0.85)


MODEL_PATH = "models/c2_tls_detector.joblib"  # Locally-trusted artifact from retrain_model.py


def load_model():
    # joblib.load() here reads a model trained and stored locally; no untrusted input.
    return joblib.load(MODEL_PATH)


def build_features(model, interval: float, cv: float, n_connections: int = 40) -> pd.DataFrame:
    cols = list(model.feature_names_in_)
    std = cv * interval
    base = {
        "connection_count": n_connections,
        "avg_duration": 0.0,
        "stddev_duration": 0.0,
        "avg_orig_bytes": 150,
        "avg_resp_bytes": 450,
        "byte_ratio": 0.33,
        "delta_t_mean": interval,
        "delta_t_std": std,
        "delta_t_cv": cv,
        "has_sni": 0,
        "is_tls13": 1,
        "sni_entropy": 0.0,
        "ja3_homogeneity": 1.0,
    }
    row = [base[c] for c in cols]
    return pd.DataFrame([row], columns=cols)


def run_sweep(model, intervals: list[float], jitters: list[float]) -> pd.DataFrame:
    rows = []
    for iv in intervals:
        for jt in jitters:
            X = build_features(model, iv, jt)
            prob = float(model.predict_proba(X)[0][1])
            rows.append({
                "interval": iv,
                "jitter": jt,
                "cv": jt,
                "std": jt * iv,
                "c2_prob": round(prob, 4),
                "detected_075": prob >= 0.75,
                "detected_085": prob >= 0.85,
            })
    return pd.DataFrame(rows)


def cop_table(df: pd.DataFrame, c_op: float) -> pd.DataFrame:
    """C_op table: operator cost per missed detection at each cell.

    C_op(cell) = C_op * P(miss | cell)
    P(miss) = 1 - P(detection at threshold 0.85)
    Additionally, tasking latency = interval * (1 + jitter), so the
    expected cost per beacon window scales with latency.
    """
    out = df.copy()
    out["p_miss"] = 1.0 - out["detected_085"].astype(float)
    out["tasking_latency"] = out["interval"] * (1.0 + out["jitter"])
    # Expected operator cost per beacon: C_op * P(miss) * (latency factor)
    # Normalise latency: max latency across all cells
    max_lat = out["tasking_latency"].max()
    out["latency_factor"] = out["tasking_latency"] / max_lat if max_lat else 0.0
    out["expected_cop"] = c_op * out["p_miss"] * out["latency_factor"]
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="C_op table from synthetic model sweep")
    parser.add_argument("--intervals", default="5,15,30")
    parser.add_argument("--jitters", default="0.0,0.05,0.10,0.15,0.20,0.30,0.50")
    parser.add_argument("--c-op", type=float, default=1000.0, help="Base operator cost per incident")
    parser.add_argument("--output", default="runs/cop_table.jsonl")
    args = parser.parse_args()

    model = load_model()
    intervals = [float(v) for v in args.intervals.split(",")]
    jitters = [float(v) for v in args.jitters.split(",")]

    print(f"Model: {_MODEL}")
    print(f"Intervals: {intervals}, Jitters: {jitters}")
    print(f"C_op base: {args.c_op}")
    print()

    df = run_sweep(model, intervals, jitters)
    cop = cop_table(df, args.c_op)

    print("## C_op Table (threshold 0.85)\n")
    print("| Interval | Jitter | CV | C2 Prob | P(miss) | Latency | Expected C_op |")
    print("|---:|---:|---:|---:|---:|---:|---:|")
    for _, r in cop.iterrows():
        print(
            f"| {r['interval']} | {r['jitter']:.2f} | {r['cv']:.2f} "
            f"| {r['c2_prob']:.4f} | {r['p_miss']:.4f} "
            f"| {r['tasking_latency']:.1f}s | {r['expected_cop']:.2f} |"
        )
    print()

    # Write JSONL
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for _, r in cop.iterrows():
            row = {k: v for k, v in r.items()}
            fh.write(json.dumps(row, default=str) + "\n")
    print(f"Wrote {len(cop)} records to {out_path}")


if __name__ == "__main__":
    main()
