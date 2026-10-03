#!/usr/bin/env python3
import os
import json
import subprocess
import tempfile
from pathlib import Path
import numpy as np
import joblib

# Import FEATURE_COLUMNS and default constants from the existing codebase
try:
    from app.feature_engineering.tls_flow_extractor import FEATURE_COLUMNS, _JA3_HOMOGENEITY_DEFAULT
except ImportError:
    # Fallback definition matching production schema if import path varies
    FEATURE_COLUMNS = [
        "connection_count", "delta_t_mean", "delta_t_std", "delta_t_cv",
        "avg_duration", "stddev_duration", "avg_orig_bytes", "avg_resp_bytes",
        "byte_ratio", "has_sni", "is_tls13", "sni_entropy", "ja3_homogeneity"
    ]
    _JA3_HOMOGENEITY_DEFAULT = 0.0  # Adjust if defined differently in your codebase

MODEL_PATH = Path("models/c2_tls_detector.joblib")
PCAP_DIR = Path("TQH-C2/sliver_tls_30s")
PCAPS = {
    0: PCAP_DIR / "sliver_tls_i30_j0.pcap",
    30: PCAP_DIR / "sliver_tls_i30_j30.pcap",
    70: PCAP_DIR / "sliver_tls_i30_j70.pcap"
}

def compute_shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    counts = Counter(s)
    length = len(s)
    return -sum((count / length) * np.log2(count / length) for count in counts.values())

def replay_pcap_to_json(pcap_path: Path, work_dir: Path) -> tuple[list[dict], list[dict]]:
    """Runs offline Zeek inside Docker with JSON logging enabled."""
    abs_pcap = pcap_path.resolve()
    abs_work = work_dir.resolve()

    cmd = [
        "docker", "run", "--rm",
        "-v", f"{abs_pcap}:/tmp/capture.pcap:ro",
        "-v", f"{abs_work}:/tmp/logs",
        "-w", "/tmp/logs",
        "zeek/zeek:latest",
        "zeek", "-r", "/tmp/capture.pcap", "local", "LogAscii::use_json=T",
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    
    conn_logs = []
    conn_file = work_dir / "conn.log"
    if conn_file.exists():
        with open(conn_file, "r") as f:
            for line in f:
                if line.strip():
                    try:
                        conn_logs.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass

    ssl_logs = []
    ssl_file = work_dir / "ssl.log"
    if ssl_file.exists():
        with open(ssl_file, "r") as f:
            for line in f:
                if line.strip():
                    try:
                        ssl_logs.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
                        
    return conn_logs, ssl_logs

def extract_features_and_p99(conn_logs: list[dict], ssl_logs: list[dict]) -> tuple[dict, float]:
    """Groups connections by (orig_h, resp_h), selects dominant C2 flow pair, and computes features & p99."""
    if not conn_logs:
        raise ValueError("No connection logs found from Zeek replay.")

    # Group by flow pair (id.orig_h, id.resp_h)
    flows = {}
    for conn in conn_logs:
        orig = conn.get("id.orig_h")
        resp = conn.get("id.resp_h")
        if not orig or not resp:
            continue
        key = (orig, resp)
        if key not in flows:
            flows[key] = []
        flows[key].append(conn)

    # Select dominant flow pair by connection count
    dominant_key = max(flows.keys(), key=lambda k: len(flows[k]))
    flow_conns = flows[dominant_key]
    
    # Sort connections by timestamp
    flow_conns.sort(key=lambda x: x.get("ts", 0.0))

    # Compute inter-arrival times (IAT)
    timestamps = [c.get("ts", 0.0) for c in flow_conns]
    deltas = np.diff(timestamps) if len(timestamps) > 1 else np.array([0.0])

    # --- DEBUGGING SNIPPET ---
    print(f"    [debug] dominant_key={dominant_key}")
    print(f"    [debug] delta_t_mean={np.mean(deltas):.3f}  n_deltas={len(deltas)}  "
          f"min={deltas.min():.3f}  max={deltas.max():.3f}")
    print(f"    [debug] raw deltas (first 15): {deltas[:15].round(2).tolist()}")
    # -------------------------

    delta_t_mean = float(np.mean(deltas)) if len(deltas) > 0 else 0.0
    delta_t_std = float(np.std(deltas)) if len(deltas) > 1 else 0.0
    delta_t_cv = float(delta_t_std / delta_t_mean) if delta_t_mean > 0 else 0.0

    # p99 latency calculation
    p99_latency = float(np.percentile(deltas, 99)) if len(deltas) > 0 else 0.0

    # Duration stats
    durations = [c.get("duration", 0.0) for c in flow_conns if c.get("duration") is not None]
    avg_duration = float(np.mean(durations)) if durations else 0.0
    stddev_duration = float(np.std(durations)) if len(durations) > 1 else 0.0

    # Bytes stats
    orig_bytes = [c.get("orig_bytes", 0) for c in flow_conns if c.get("orig_bytes") is not None]
    resp_bytes = [c.get("resp_bytes", 0) for c in flow_conns if c.get("resp_bytes") is not None]
    avg_orig_bytes = float(np.mean(orig_bytes)) if orig_bytes else 0.0
    avg_resp_bytes = float(np.mean(resp_bytes)) if resp_bytes else 0.0
    byte_ratio = float(avg_orig_bytes / avg_resp_bytes) if avg_resp_bytes > 0 else 0.0

    # SSL / TLS metadata matching dominant flow
    flow_ssl = [s for s in ssl_logs if s.get("id.orig_h") == dominant_key[0] and s.get("id.resp_h") == dominant_key[1]]
    
    has_sni = 1.0 if any(s.get("server_name") for s in flow_ssl) else 0.0
    is_tls13 = 1.0 if any(s.get("version") == "TLSv13" for s in flow_ssl) else 0.0
    
    server_names = [s.get("server_name") for s in flow_ssl if s.get("server_name")]
    sni_entropy = compute_shannon_entropy(server_names[0]) if server_names else 0.0

    features = {
        "connection_count": float(len(flow_conns)),
        "delta_t_mean": delta_t_mean,
        "delta_t_std": delta_t_std,
        "delta_t_cv": delta_t_cv,
        "avg_duration": avg_duration,
        "stddev_duration": stddev_duration,
        "avg_orig_bytes": avg_orig_bytes,
        "avg_resp_bytes": avg_resp_bytes,
        "byte_ratio": byte_ratio,
        "has_sni": has_sni,
        "is_tls13": is_tls13,
        "sni_entropy": sni_entropy,
        "ja3_homogeneity": float(_JA3_HOMOGENEITY_DEFAULT)
    }

    return features, p99_latency, dominant_key, len(flow_conns)

def main():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f"Trained model not found at {MODEL_PATH}")

    model = joblib.load(MODEL_PATH)
    results_summary = []

    print("=== TQH-C2 Offline PCAP Replay & Scoring ===")
    
    for jitter_val, pcap_path in PCAPS.items():
        if not pcap_path.exists():
            print(f"[-] PCAP not found: {pcap_path}")
            continue

        print(f"\nProcessing Jitter J={jitter_val}% ({pcap_path.name})...")
        with tempfile.TemporaryDirectory() as tmpdir:
            work_dir = Path(tmpdir)
            conn_logs, ssl_logs = replay_pcap_to_json(pcap_path, work_dir)
            features, p99_lat, flow_pair, conn_count = extract_features_and_p99(conn_logs, ssl_logs)

            # Construct feature vector in exact FEATURE_COLUMNS order
            X = [[features[col] for col in FEATURE_COLUMNS]]
            
            # Predict probabilities
            probs = model.predict_proba(X)[0]
            # Assuming binary classification where index 1 or class 1 is C2
            p_c2 = float(probs[1]) if len(probs) > 1 else float(probs[0])
            detected_085 = p_c2 >= 0.85

            print(f"  * Dominant Flow Pair: {flow_pair[0]} -> {flow_pair[1]}")
            print(f"  * Connection Count  : {conn_count}")
            print(f"  * Delta T CV        : {features['delta_t_cv']:.4f}")
            print(f"  * P(C2) Score       : {p_c2:.4f}")
            print(f"  * Detected (>=0.85) : {detected_085}")
            print(f"  * P99 Latency (s)   : {p99_lat:.4f}")

            results_summary.append({
                "jitter": jitter_val,
                "conn_count": conn_count,
                "delta_t_cv": features['delta_t_cv'],
                "p_c2": p_c2,
                "p99_latency": p99_lat
            })

    print("\n" + "="*50)
    print("TQH-C2 CROSS-VALIDATION SUMMARY TABLE")
    print("="*50)
    print(f"{'Jitter Label':<12} | {'Conn Count':<12} | {'Delta T CV':<12} | {'P(C2)':<10} | {'p99 Latency (s)':<15}")
    print("-" * 70)
    for res in results_summary:
        print(f"J={res['jitter']:<9} | {res['conn_count']:<12} | {res['delta_t_cv']:<12.4f} | {res['p_c2']:<10.4f} | {res['p99_latency']:<15.4f}")
    print("="*50)

if __name__ == "__main__":
    main()
