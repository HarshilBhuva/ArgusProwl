#!/usr/bin/env python3
"""Lightweight Python script to simulate TLS C2 beaconing traffic.
Used to generate realistic testing data for the ML flow feature extractor.
"""

import argparse
import csv
import logging
import os
import random
import ssl
import time
import urllib.error
import urllib.request

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)


def simulate_c2_beacon(
    target: str,
    interval: float,
    jitter: float,
    count: int
) -> None:
    """Simulates TLS C2 beaconing traffic with configurable interval and jitter."""
    logger.info(
        f"Starting C2 simulation: target={target}, interval={interval}s, "
        f"jitter={jitter * 100}%, count={count}"
    )

    csv_path = "beacon_ground_truth.csv"
    file_exists = os.path.exists(csv_path)
    with open(csv_path, mode="a", newline="") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["sequence_id", "target_ip", "client_start_ts", "client_end_ts", "elapsed_time"])

    for i in range(1, count + 1):
        # Force complete socket termination and SSL context tear-down on EVERY iteration
        # This ensures each beacon triggers a distinct TCP handshake
        context = ssl.create_default_context()
        if hasattr(ssl, "TLSVersion"):
            try:
                context.minimum_version = ssl.TLSVersion.TLSv1_3
            except ValueError:
                pass

        status_code = None
        client_start_ts = time.time()
        try:
            req = urllib.request.Request(
                target,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) C2Sim/1.0",
                    "Connection": "close"
                }
            )
            with urllib.request.urlopen(req, context=context, timeout=10.0) as response:
                status_code = response.getcode()
        except urllib.error.HTTPError as e:
            status_code = e.code
        except urllib.error.URLError as e:
            status_code = f"Error: {e.reason}"
        except Exception as e:
            status_code = f"Exception: {e}"
        client_end_ts = time.time()

        elapsed_time = client_end_ts - client_start_ts

        with open(csv_path, mode="a", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([i, target, client_start_ts, client_end_ts, elapsed_time])

        logger.info(f"Beacon {i:03d}/{count:03d} -> {target} | Status: {status_code} | Elapsed: {elapsed_time:.3f}s")

        if i < count:
            # Compensated sleep logic
            base_sleep = max(0, interval - elapsed_time)

            # Calculate sleep duration with jitter based on base_sleep
            # Jitter is a percentage (e.g., 0.1 for 10%)
            jitter_amount = random.uniform(-jitter * base_sleep, jitter * base_sleep)
            sleep_time = max(0.1, base_sleep + jitter_amount)  # Ensure positive sleep

            logger.debug(f"Sleeping for {sleep_time:.2f} seconds before next beacon...")
            time.sleep(sleep_time)

    logger.info("Simulation completed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Simulate TLS C2 beaconing traffic."
    )
    parser.add_argument(
        "--target",
        type=str,
        default="https://1.1.1.1",
        help="Target URL (default: https://1.1.1.1)",
    )
    parser.add_argument(
        "--interval",
        type=float,
        default=5.0,
        help="Base beacon interval in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--jitter",
        type=float,
        default=0.0,
        help="Percentage jitter between 0.0 and 1.0 (default: 0.0)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=30,
        help="Number of beacons to send (default: 30)",
    )

    args = parser.parse_args()

    if not (0.0 <= args.jitter <= 1.0):
        parser.error("Jitter must be between 0.0 and 1.0")

    simulate_c2_beacon(
        target=args.target,
        interval=args.interval,
        jitter=args.jitter,
        count=args.count
    )
