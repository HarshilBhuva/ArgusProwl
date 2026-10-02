#!/usr/bin/env python3
"""Automated experiment harness: detection confidence vs jitter/interval.

Runs a full factorial sweep of C2 beacon intervals and jitter levels,
captures the resulting Zeek TLS features in ClickHouse, scores each flow
pair with the trained RandomForest model, and writes a structured JSONL
file plus a formatted Markdown table to stdout.

Usage:
    .venv/bin/python scripts/evaluate_jitter_boundary.py
    .venv/bin/python scripts/evaluate_jitter_boundary.py --intervals 5,30 --jitters 0.0,0.5 --count 10
    .venv/bin/python scripts/evaluate_jitter_boundary.py --output runs/jitter_results.jsonl
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.detection.detectors.tls_c2_detector import TLSC2Detector  # noqa: E402
from app.feature_engineering.tls_flow_extractor import FEATURE_COLUMNS  # noqa: E402
from scripts.simulate_preflight import preflight_check  # noqa: E402

logger = logging.getLogger(__name__)

# Defaults matching the experiment specification.
_DEFAULT_INTERVALS = [5, 15, 30]
_DEFAULT_JITTERS = [0.0, 0.10, 0.25, 0.50, 0.75, 1.00]
_DEFAULT_COUNT = 20
_DEFAULT_OUTPUT = "runs/jitter_boundary_results.jsonl"
_DEFAULT_CH_URL = "http://localhost:8123"
_DEFAULT_TARGET = "https://127.0.0.1:4443"

_DEFAULT_INGEST_WAIT = 8  # seconds for Zeek/Vector flush after beacon run

# Probability thresholds used for the detection-status column.
_THRESHOLDS = (0.75, 0.85)


# ---------------------------------------------------------------------------
# ClickHouse client (mirrors scripts/test_detector.py for consistency)
# ---------------------------------------------------------------------------

class ClickHouseJSONClient:
    """Lightweight ClickHouse HTTP client that returns JSONEachRow via urllib."""

    def __init__(self, url: str = _DEFAULT_CH_URL, database: str = "argusprowl") -> None:
        self.database = database
        self.base_url = url

    def query(self, sql: str) -> list[dict[str, Any]]:
        """POST a query to ClickHouse HTTP port and return parsed JSON rows.

        Includes retry logic and GET fallback to handle transient CI issues
        where POST requests occasionally return 404.
        """
        params = {
            'database': self.database,
            'default_format': 'JSONEachRow'
        }
        url = f"{self.base_url}/?{urllib.parse.urlencode(params)}"
        sql_bytes = sql.encode('utf-8')
        max_retries = 3

        for attempt in range(1, max_retries + 1):
            try:
                # Try POST first
                req = urllib.request.Request(url, data=sql_bytes, method='POST')
                with urllib.request.urlopen(req, timeout=30) as response:
                    body = response.read().decode('utf-8')
                    return [json.loads(line) for line in body.splitlines() if line.strip()]
            except urllib.error.HTTPError as e:
                if e.code == 404 and attempt < max_retries:
                    # 404 is transient in CI, retry with GET fallback
                    try:
                        get_url = f"{self.base_url}/?{urllib.parse.urlencode(params)}&query={urllib.parse.quote(sql)}"
                        with urllib.request.urlopen(get_url, timeout=30) as response:
                            body = response.read().decode('utf-8')
                            return [json.loads(line) for line in body.splitlines() if line.strip()]
                    except Exception:
                        pass  # Fall through to next retry attempt
                elif e.code == 404:
                    raise RuntimeError(f"ClickHouse query failed: HTTP 404 after {max_retries} attempts")
                else:
                    raise RuntimeError(f"ClickHouse query failed: HTTP {e.code}: {e.read().decode()[:200]}")
            except Exception as e:
                if attempt == max_retries:
                    raise RuntimeError(f"ClickHouse query failed: {e}")
                # Retry on transient errors (network timeouts, etc.)
                time.sleep(0.5)


# ---------------------------------------------------------------------------
# Beacon runner
# ---------------------------------------------------------------------------

def run_beacon(
    target: str,
    interval: float,
    jitter: float,
    count: int,
) -> subprocess.CompletedProcess[str]:
    """Run ``simulate_c2_beacon.py`` as a subprocess and return the result."""
    script = Path(__file__).resolve().parent / "simulate_c2_beacon.py"
    cmd = [
        sys.executable, str(script),
        "--target", target,
        "--interval", str(interval),
        "--jitter", str(jitter),
        "--count", str(count),
    ]
    logger.info("Running beacon: %s", " ".join(str(c) for c in cmd))
    timeout_seconds = int(interval * (1 + jitter) * count * 1.5) + 60
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_seconds)  # noqa: S603


# ---------------------------------------------------------------------------
# Score extraction
# ---------------------------------------------------------------------------

def score_flow_pair(
    client: ClickHouseJSONClient,
    detector: TLSC2Detector,
    destination_ip: str,
    start_time: Any | None = None,
    end_time: Any | None = None,
) -> dict[str, Any] | None:
    """Extract features and score the flow pair for *destination_ip*.

    Returns a dict with features + probabilities, or ``None`` if the pair
    is absent from the feature frame (e.g. Zeek has not yet ingested the
    records).
    """
    if detector.model is None:
        logger.warning("Model not loaded; skipping scoring.")
        return None

    try:
        features = detector._extractor.extract_features_from_clickhouse(  # noqa: SLF001
            client,
            time_window_minutes=detector._lookback_minutes,  # noqa: SLF001
            start_time=start_time,
            end_time=end_time,
        )
    except Exception as exc:
        logger.error("Feature extraction failed: %s", exc)
        return None

    if features.empty:
        return None

    missing = [col for col in FEATURE_COLUMNS if col not in features.columns]
    if missing:
        logger.error("Missing feature columns: %s", missing)
        return None

    # Filter to the target destination IP (extracted from the HTTPS URL).
    m = re.search(r"//([^/:]+)", destination_ip)
    if not m:
        logger.error("Cannot parse destination IP from %s", destination_ip)
        return None
    dest_ip = m.group(1)
    rows = features[features["id_resp_h"] == dest_ip]
    if rows.empty:
        logger.debug("No flow pair found for destination %s", dest_ip)
        return None

    matrix = rows[list(FEATURE_COLUMNS)].copy()
    try:
        probabilities = detector.model.predict_proba(matrix)[:, 1]
    except Exception as exc:
        logger.error("Model scoring failed: %s", exc)
        return None

    out = rows.copy()
    out["c2_probability"] = probabilities
    # Take the first (and expected only) row.
    record = out.iloc[0].to_dict()
    record["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return record


# ---------------------------------------------------------------------------
# Main sweep
# ---------------------------------------------------------------------------

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Jitter/interval boundary experiment for TLS C2 detection."
    )
    parser.add_argument(
        "--intervals",
        type=str,
        default=",".join(str(i) for i in _DEFAULT_INTERVALS),
        help=f"Comma-separated beacon intervals in seconds (default: {_DEFAULT_INTERVALS!r})",
    )
    parser.add_argument(
        "--jitters",
        type=str,
        default=",".join(str(j) for j in _DEFAULT_JITTERS),
        help=f"Comma-separated jitter fractions (default: {_DEFAULT_JITTERS!r})",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=_DEFAULT_COUNT,
        help=f"Beacons per run (default: {_DEFAULT_COUNT})",
    )
    parser.add_argument(
        "--target",
        type=str,
        default=_DEFAULT_TARGET,
        help=f"Beacon destination URL (default: {_DEFAULT_TARGET})",
    )
    parser.add_argument(
        "--output",
        type=str,
        default=_DEFAULT_OUTPUT,
        help=f"JSONL output path (default: {_DEFAULT_OUTPUT})",
    )
    parser.add_argument(
        "--ingest-wait",
        type=int,
        default=_DEFAULT_INGEST_WAIT,
        help=f"Seconds to wait for Zeek/Vector ingestion after each beacon run (default: {_DEFAULT_INGEST_WAIT})",
    )
    parser.add_argument(
        "--lookback",
        type=int,
        default=60,
        help="Detector lookback window in minutes (default: 60)",
    )
    parser.add_argument(
        "--ch-url",
        type=str,
        default=_DEFAULT_CH_URL,
        help=f"ClickHouse HTTP URL (default: {_DEFAULT_CH_URL})",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        help="Logging level (default: INFO)",
    )
    return parser.parse_args()


def _expand_list(arg: str, default: list[Any], parse=float) -> list[Any]:
    return [parse(v.strip()) for v in arg.split(",")]


def main() -> None:
    args = _parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    intervals = _expand_list(args.intervals, _DEFAULT_INTERVALS, int)
    jitters = _expand_list(args.jitters, _DEFAULT_JITTERS, float)

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    client = ClickHouseJSONClient(url=args.ch_url)
    detector = TLSC2Detector(probability_threshold=0.85, lookback_minutes=args.lookback)

    import re as _re
    _m = _re.search(r"//([^/:]+)", args.target)
    _target_ip = _m.group(1) if _m else args.target
    if not preflight_check(client, _target_ip, timeout=60):
        logger.error(
            "Pre-flight check failed: no ClickHouse data for %s. "
            "Run simulate_c2_beacon.py first, then re-run.",
            _target_ip,
        )
        sys.exit(1)

    results: list[dict[str, Any]] = []
    table_rows: list[tuple[int, float, float, float, float, float, str]] = []

    total = len(intervals) * len(jitters)
    idx = 0

    for interval in intervals:
        for jitter in jitters:
            idx += 1
            logger.info("[%d/%d] interval=%ds jitter=%.2f", idx, total, interval, jitter)

            # Calculate Attacker Tax metric: maximum expected tasking latency
            max_tasking_latency = interval * (1 + jitter)

            record: dict[str, Any] = {
                "interval": interval,
                "jitter": jitter,
                "max_tasking_latency": max_tasking_latency,
                "count": args.count,
                "target": args.target,
                "connection_count": None,
                "delta_t_mean": None,
                "delta_t_std": None,
                "delta_t_cv": None,
                "c2_probability": None,
                "detected_075": None,
                "detected_085": None,
                "status": "pending",
                "error": None,
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }

            # Run the beacon.
            try:
                run_start_ts = datetime.now(timezone.utc)
                proc = run_beacon(args.target, interval, jitter, args.count)
                if proc.returncode != 0:
                    record["status"] = "beacon_failed"
                    record["error"] = proc.stderr.strip() or proc.stdout.strip()
                    logger.warning("Beacon exited %d: %s", proc.returncode, record["error"])
                else:
                    record["status"] = "beacon_ok"
            except Exception as exc:
                record["status"] = "beacon_error"
                record["error"] = str(exc)
                logger.error("Beacon exception: %s", exc)

            # Wait for ingestion.
            if record["status"] == "beacon_ok":
                logger.debug("Waiting %ds for Zeek/Vector ingestion...", args.ingest_wait)
                logger.info("Waiting 15 seconds for Vector to flush final logs to ClickHouse...")
                time.sleep(15)
                run_end_ts = datetime.now(timezone.utc)

                # Score the flow pair.
                scored = score_flow_pair(client, detector, args.target, start_time=run_start_ts, end_time=run_end_ts)
                if scored is not None:
                    record["connection_count"] = int(scored.get("connection_count", 0))

                    if record["connection_count"] < int(args.count * 0.8):
                        record["status"] = "insufficient_samples"
                        record["error"] = f"Expected {args.count} connections, got {record['connection_count']}."
                        logger.error("Insufficient samples: %s", record["error"])
                        record["c2_probability"] = None
                    else:
                        record["delta_t_mean"] = round(float(scored.get("delta_t_mean", 0.0)), 4)
                        record["delta_t_std"] = round(float(scored.get("delta_t_std", 0.0)), 4)
                        record["delta_t_cv"] = round(float(scored.get("delta_t_cv", 0.0)), 6)
                        prob = float(scored.get("c2_probability", 0.0))
                        record["c2_probability"] = round(prob, 4)
                        record["detected_075"] = prob >= 0.75
                        record["detected_085"] = prob >= 0.85

                        if prob >= 0.85:
                            record["status"] = "detected_high"
                        elif prob >= 0.75:
                            record["status"] = "detected_low"
                        else:
                            record["status"] = "below_threshold"
                else:
                    record["status"] = "no_flow_found"
                    logger.warning("No flow pair found for target %s after beacon", args.target)

            results.append(record)

            # Collect row for the Markdown table.
            table_rows.append((
                interval,
                jitter,
                max_tasking_latency,
                record["delta_t_mean"],
                record["delta_t_cv"],
                record["c2_probability"],
                record["status"],
            ))

    # Write JSONL.
    with output_path.open("w", encoding="utf-8") as fh:
        for rec in results:
            fh.write(json.dumps(rec, default=str) + "\n")
    logger.info("Wrote %d records to %s", len(results), output_path)

    # Print Markdown table.
    print("\n## Jitter/Interval Boundary Results\n")
    print("| Interval (s) | Jitter (%) | Max Latency (s) | Mean Δt | CV | C2 Prob | Status |")
    print("|---:|---:|---:|---:|---:|---:|---|")
    for iv, jt, max_lat, dt_mean, cv, prob, status in table_rows:
        dt_mean_s = f"{dt_mean:.2f}" if dt_mean is not None else "N/A"
        cv_s = f"{cv:.4f}" if cv is not None else "N/A"
        prob_s = f"{prob:.4f}" if prob is not None else "N/A"
        max_lat_s = f"{max_lat:.2f}" if max_lat is not None else "N/A"
        print(f"| {iv} | {jt:.2f} | {max_lat_s} | {dt_mean_s} | {cv_s} | {prob_s} | {status} |")
    print()

    # Summary counts.
    detected = sum(1 for r in results if r["detected_085"] is True)
    total_run = sum(1 for r in results if r["status"] != "beacon_failed" and r["status"] != "beacon_error")
    print(f"Summary: {detected}/{total_run} beacons detected at threshold 0.85")
    print(f"Output:  {output_path}")


if __name__ == "__main__":
    main()
