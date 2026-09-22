#!/usr/bin/env python3
"""Lightweight Python script to simulate TLS C2 beaconing traffic.
Used to generate realistic testing data for the ML flow feature extractor.
"""

import argparse
import logging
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

    # Force the highest available TLS version (preferring TLS 1.3)
    # The default context usually enables TLS 1.2 and TLS 1.3
    context = ssl.create_default_context()

    # Try to enforce minimum TLS 1.3 if OS/OpenSSL supports it,
    # otherwise defaults to normal high security behavior.
    if hasattr(ssl, "TLSVersion"):
        try:
            # We enforce TLSv1.3 as the minimum if supported for the simulation,
            # but gracefully fallback if not.
            context.minimum_version = ssl.TLSVersion.TLSv1_3
        except ValueError:
            pass

    for i in range(1, count + 1):
        status_code = None
        try:
            req = urllib.request.Request(
                target,
                headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) C2Sim/1.0"}
            )
            with urllib.request.urlopen(req, context=context, timeout=10.0) as response:
                status_code = response.getcode()
        except urllib.error.HTTPError as e:
            status_code = e.code
        except urllib.error.URLError as e:
            status_code = f"Error: {e.reason}"
        except Exception as e:
            status_code = f"Exception: {e}"

        logger.info(f"Beacon {i:03d}/{count:03d} -> {target} | Status: {status_code}")

        if i < count:
            # Calculate sleep duration with jitter
            # Jitter is a percentage (e.g., 0.1 for 10%)
            jitter_amount = random.uniform(-jitter * interval, jitter * interval)
            sleep_time = max(0.1, interval + jitter_amount)  # Ensure positive sleep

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
