#!/usr/bin/env python3
"""Evaluate TLS C2 detection model sensitivity across shrinking observation windows.

Performs window ablation analysis by instantiating TLSC2Detector across different
lookback window durations (in minutes) against ClickHouse telemetry, extracting the
connection count and final C2 probability score for a designated target IP.

Usage:
    python scripts/evaluate_window_ablation.py
    python scripts/evaluate_window_ablation.py --target 1.1.1.1 --windows 60,30,15,10,5
    python scripts/evaluate_window_ablation.py --ch-url http://localhost:8123
"""

from __future__ import annotations

import argparse
import json
import logging
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

# Ensure project root is on sys.path for direct script execution
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.detection.detectors.tls_c2_detector import TLSC2Detector  # noqa: E402
from scripts.simulate_preflight import preflight_check  # noqa: E402

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


class ClickHouseJSONClient:
    """Lightweight ClickHouse client that returns JSONEachRow."""

    def __init__(self, url: str = "http://localhost:8123") -> None:
        self.url = f"{url}/?default_format=JSONEachRow"

    def query(self, sql: str) -> list[dict[str, Any]]:
        """POST a query to ClickHouse and return parsed JSON rows."""
        req = urllib.request.Request(
            self.url,
            data=sql.encode("utf-8"),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15.0) as response:
                content = response.read().decode("utf-8")
                results: list[dict[str, Any]] = []
                for line in content.strip().split("\n"):
                    if line.strip():
                        results.append(json.loads(line))
                return results
        except urllib.error.URLError as exc:
            logger.error("Failed to connect to ClickHouse at %s: %s", self.url, exc)
            return []
        except Exception as exc:
            logger.error("An error occurred querying ClickHouse: %s", exc)
            return []


def _parse_target_ip(target: str) -> str:
    """Normalize target string to an IP address or hostname."""
    target_clean = target.strip()
    if "://" in target_clean:
        match = re.search(r"//([^/:]+)", target_clean)
        if match:
            return match.group(1)
    return target_clean




def _parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Evaluate TLS C2 detection sensitivity across shrinking lookback windows."
    )
    parser.add_argument(
        "--target",
        type=str,
        default="127.0.0.1",
        help="Target destination IP to analyze (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--windows",
        type=str,
        default="60,30,15,10,5",
        help="Comma-separated list of lookback windows in minutes (default: 60,30,15,10,5)",
    )
    parser.add_argument(
        "--ch-url",
        type=str,
        default="http://localhost:8123",
        help="ClickHouse HTTP URL (default: http://localhost:8123)",
    )
    return parser.parse_args()


def main() -> None:
    """Run window ablation analysis across configured lookback intervals."""
    args = _parse_args()
    target_ip = _parse_target_ip(args.target)

    try:
        windows = [int(w.strip()) for w in args.windows.split(",") if w.strip()]
    except ValueError as exc:
        logger.error("Invalid window specification '%s': %s", args.windows, exc)
        sys.exit(1)

    client = ClickHouseJSONClient(url=args.ch_url)

    if not preflight_check(client, target_ip, timeout=60):
        logger.error(
            "Pre-flight check failed: no ClickHouse data for %s. "
            "Run simulate_c2_beacon.py first, then re-run.",
            target_ip,
        )
        sys.exit(1)

    table_rows: list[dict[str, Any]] = []

    logger.info("Starting window ablation evaluation for target: %s", target_ip)
    logger.info("Evaluating lookback windows (minutes): %s", windows)

    for window in windows:
        logger.info("Evaluating window: %d minutes...", window)
        detector = TLSC2Detector(probability_threshold=0.75, lookback_minutes=window)
        detections = detector.analyze(client)

        # Filter detections for the target IP
        target_detection = None
        for detection in detections:
            dest_ip = detection.metadata.get("destination_ip")
            src_ip = detection.metadata.get("source_ip")
            if target_ip in (dest_ip, src_ip):
                target_detection = detection
                break

        if target_detection is not None:
            flow_stats = target_detection.metadata.get("flow_statistics", {})
            conn_count = flow_stats.get("connection_count")
            prob = target_detection.metadata.get("c2_probability")
            table_rows.append(
                {
                    "window": window,
                    "connection_count": conn_count if conn_count is not None else "N/A",
                    "c2_probability": f"{prob:.4f}" if prob is not None else "N/A",
                    "status": "Detected",
                }
            )
        else:
            table_rows.append(
                {
                    "window": window,
                    "connection_count": "N/A",
                    "c2_probability": "N/A",
                    "status": "No flows captured / Below threshold",
                }
            )

    # Print Markdown summary table
    print("\n## Window Ablation Evaluation Results\n")
    print(f"**Target IP:** `{target_ip}`  ")
    print(f"**Detector Threshold:** `0.75`\n")
    print("| Lookback Window (min) | Connection Count | C2 Probability | Status |")
    print("|---:|---:|---:|---|")
    for row in table_rows:
        print(
            f"| {row['window']} | {row['connection_count']} | {row['c2_probability']} | {row['status']} |"
        )
    print()


if __name__ == "__main__":
    main()
