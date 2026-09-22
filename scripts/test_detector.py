#!/usr/bin/env python3
"""Execute the ML detector directly against ClickHouse data.

Supports two output modes:
  - Default: human-readable summary of detections.
  - ``--log-scores-only``: raw JSONL lines to stdout for ROC/AUC and FPR
    analysis across baseline and mixed-load runs.
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from app.detection.detectors.tls_c2_detector import TLSC2Detector
from app.feature_engineering.tls_flow_extractor import FEATURE_COLUMNS

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


class ClickHouseJSONClient:
    """Lightweight ClickHouse client that returns JSONEachRow."""

    def __init__(self, url: str = "http://localhost:8123"):
        self.url = f"{url}/?default_format=JSONEachRow"

    def query(self, sql: str) -> list[dict[str, Any]]:
        """POSTs a query to ClickHouse and yields parsed JSON objects."""
        req = urllib.request.Request(
            self.url,
            data=sql.encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10.0) as response:
                content = response.read().decode("utf-8")
                results = []
                for line in content.strip().split("\n"):
                    if line.strip():
                        results.append(json.loads(line))
                return results
        except urllib.error.URLError as e:
            logger.error("Failed to connect to ClickHouse: %s", e)
            return []
        except Exception as e:
            logger.error("An error occurred querying ClickHouse: %s", e)
            return []


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the TLS C2 detector against ClickHouse and emit scores."
    )
    parser.add_argument(
        "--ch-url",
        type=str,
        default="http://localhost:8123",
        help="ClickHouse HTTP URL (default: http://localhost:8123)",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=0.85,
        help="C2 probability threshold for detection (default: 0.85)",
    )
    parser.add_argument(
        "--lookback",
        type=int,
        default=60,
        help="Sliding window lookback in minutes (default: 60)",
    )
    parser.add_argument(
        "--log-scores-only",
        action="store_true",
        default=False,
        help="Suppress human-readable formatting; emit raw JSONL to stdout.",
    )
    return parser.parse_args()


def _emit_score_line(row: dict[str, Any]) -> None:
    """Print a single JSONL score record to stdout."""
    record = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source_ip": row.get("id_orig_h", ""),
        "destination_ip": row.get("id_resp_h", ""),
        "c2_probability": round(float(row.get("c2_probability", 0.0)), 4),
        "delta_t_mean": round(float(row.get("delta_t_mean", 0.0)), 4),
        "delta_t_cv": round(float(row.get("delta_t_cv", 0.0)), 6),
        "connection_count": int(row.get("connection_count", 0)),
    }
    print(json.dumps(record))


def _score_all_pairs(
    client: ClickHouseJSONClient,
    detector: TLSC2Detector,
) -> list[dict[str, Any]]:
    """Return every scored (id_orig_h, id_resp_h) pair with its c2_probability.

    This is used by ``--log-scores-only`` to feed ROC/AUC tools with the full
    score distribution (both above and below threshold).
    """
    if detector.model is None:
        logger.error("TLS C2 model is not loaded; cannot emit scores.")
        return []

    try:
        features = detector._extractor.extract_features_from_clickhouse(  # noqa: SLF001
            client, time_window_minutes=detector._lookback_minutes  # noqa: SLF001
        )
    except Exception as exc:
        logger.error("Feature extraction failed: %s", exc)
        return []

    if features.empty:
        return []

    missing = [col for col in FEATURE_COLUMNS if col not in features.columns]
    if missing:
        logger.error("Feature frame missing columns: %s", missing)
        return []

    matrix = features[list(FEATURE_COLUMNS)].copy()
    try:
        probabilities = detector.model.predict_proba(matrix)[:, 1]
    except Exception as exc:
        logger.error("Model scoring failed: %s", exc)
        return []

    scored = features.copy()
    scored["c2_probability"] = probabilities
    return scored.to_dict(orient="records")


def main() -> None:
    args = _parse_args()

    client = ClickHouseJSONClient(url=args.ch_url)
    logger.info(
        "Instantiating TLSC2Detector (threshold=%.2f, lookback=%dmin)...",
        args.threshold,
        args.lookback,
    )
    detector = TLSC2Detector(probability_threshold=args.threshold, lookback_minutes=args.lookback)

    if args.log_scores_only:
        rows = _score_all_pairs(client, detector)
        for row in rows:
            _emit_score_line(row)
        return

    # Human-readable mode: only pairs above threshold.
    logger.info("Running detection analysis...")
    try:
        results = detector.analyze(client)
    except Exception as exc:
        logger.error("Analysis failed: %s", exc)
        sys.exit(1)

    if not results:
        logger.info("No C2 beaconing detected or an error occurred.")
    else:
        logger.warning("Detected %d potential C2 channel(s)!", len(results))
        for res in results:
            meta = res.metadata or {}
            print("-" * 60)
            print(f"Source IP:      {meta.get('source_ip')}")
            print(f"Destination IP: {meta.get('destination_ip')}")
            print(f"Confidence:     {res.confidence:.2%}")
            print(f"Score (Prob):   {meta.get('c2_probability'):.4f}")
            print(
                f"Flow Metadata:  "
                f"{json.dumps(meta.get('flow_statistics', {}), indent=2)}"
            )


if __name__ == "__main__":
    main()
