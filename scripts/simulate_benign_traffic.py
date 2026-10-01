#!/usr/bin/env python3
"""Asynchronous benign traffic simulator for false-positive baseline capture.

Generates realistic legitimate TLS traffic across profile types (including zero-jitter
automated machine telemetry) so that Zeek emits real ``raw_zeek_ssl`` records
(TLS handshakes, durations, bytes) while the detector is running. Results are printed to stdout on shutdown.

Usage:
    .venv/bin/python scripts/simulate_benign_traffic.py --profile all --duration 300
    .venv/bin/python scripts/simulate_benign_traffic.py --profile slack_heartbeat,websocket,ntp_sync --duration 120
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import random
import signal
import ssl
import sys
import time
from datetime import datetime, timezone
from typing import Any

import aiohttp

logger = logging.getLogger(__name__)

# Targets chosen for realism; all support TLS 1.2+ and are safe for testing.
_TARGETS = {
    "websocket": "wss://echo.websocket.events",
    "slack_heartbeat": "https://slack.com",
    "https_longpoll": "https://api.github.com",
    "media_stream": "https://commondatastorage.googleapis.com/gtv-videos-bucket/sample/ForBiggerBlazes.mp4",
    "ntp_sync": "https://time.cloudflare.com",
    "metrics_scrape": "https://cloudflare.com/cdn-cgi/trace",
    "dns_keepalive": "https://dns.google/dns-query",
}

# Each profile maps to (min_interval, max_interval) in seconds.
_INTERVAL_RANGES: dict[str, tuple[float, float]] = {
    "websocket": (15.0, 30.0),
    "slack_heartbeat": (5.0, 10.0),
    "https_longpoll": (30.0, 60.0),
    "media_stream": (2.0, 5.0),
    "ntp_sync": (64.0, 64.0),
    "metrics_scrape": (15.0, 15.0),
    "dns_keepalive": (5.0, 5.0),
}

_DEFAULT_TARGET = "https://dns.google"


# ---------------------------------------------------------------------------
# Profile workers
# ---------------------------------------------------------------------------


async def _worker_websocket(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Ping a public echo WebSocket endpoint at a periodic interval.

    NOTE: CERT_NONE is used intentionally here because echo.websocket.events
    is a public test endpoint that does not present a verifiable certificate
    chain. Do not use this setting against untrusted hosts in production.
    """
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    connector = aiohttp.TCPConnector(ssl=ssl_ctx)

    try:
        while not stop_event.is_set():
            try:
                await asyncio.sleep(random.uniform(interval_lo, interval_hi))
            except asyncio.CancelledError:
                break

            if stop_event.is_set():
                break

            try:
                async with session.get(
                    _TARGETS["websocket"], timeout=aiohttp.ClientTimeout(total=10)
                ) as resp:
                    _ = await resp.read()
                    stats["requests"] += 1
                    stats["last_ts"] = datetime.now(timezone.utc).isoformat()
            except Exception as exc:  # noqa: BLE001
                logger.debug("websocket worker request failed: %s", exc)
    finally:
        await connector.close()


async def _worker_slack_heartbeat(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Simulate a chat-app presence heartbeat with low-interval periodicity."""
    while not stop_event.is_set():
        try:
            await asyncio.sleep(random.uniform(interval_lo, interval_hi))
        except asyncio.CancelledError:
            break

        if stop_event.is_set():
            break

        try:
            async with session.get(
                _TARGETS["slack_heartbeat"],
                timeout=aiohttp.ClientTimeout(total=5),
                allow_redirects=False,
            ) as resp:
                stats["requests"] += 1
                stats["last_ts"] = datetime.now(timezone.utc).isoformat()
        except Exception as exc:  # noqa: BLE001
            logger.debug("slack_heartbeat worker request failed: %s", exc)


async def _worker_https_longpoll(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Simulate background API polling (email / notification style)."""
    while not stop_event.is_set():
        try:
            await asyncio.sleep(random.uniform(interval_lo, interval_hi))
        except asyncio.CancelledError:
            break

        if stop_event.is_set():
            break

        try:
            async with session.get(
                _TARGETS["https_longpoll"],
                timeout=aiohttp.ClientTimeout(total=15),
            ) as resp:
                _ = await resp.read()
                stats["requests"] += 1
                stats["last_ts"] = datetime.now(timezone.utc).isoformat()
        except Exception as exc:  # noqa: BLE001
            logger.debug("https_longpoll worker request failed: %s", exc)


async def _worker_media_stream(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Simulate HTTP range-request video buffering (burst chunks)."""
    while not stop_event.is_set():
        try:
            await asyncio.sleep(random.uniform(interval_lo, interval_hi))
        except asyncio.CancelledError:
            break

        if stop_event.is_set():
            break

        try:
            # Use a Range header to simulate streaming byte-range requests.
            headers = {"Range": "bytes=0-10000"}
            async with session.get(
                _TARGETS["media_stream"],
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                _ = await resp.read()
                stats["requests"] += 1
                stats["last_ts"] = datetime.now(timezone.utc).isoformat()
        except Exception as exc:  # noqa: BLE001
            logger.debug("media_stream worker request failed: %s", exc)


async def _worker_ntp_sync(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Simulate rigid time synchronization polling (zero jitter, 64s)."""
    while not stop_event.is_set():
        try:
            await asyncio.sleep(random.uniform(interval_lo, interval_hi))
        except asyncio.CancelledError:
            break

        if stop_event.is_set():
            break

        try:
            async with session.get(
                _TARGETS["ntp_sync"],
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                _ = await resp.read()
                stats["requests"] += 1
                stats["last_ts"] = datetime.now(timezone.utc).isoformat()
        except Exception as exc:  # noqa: BLE001
            logger.debug("ntp_sync worker request failed: %s", exc)


async def _worker_metrics_scrape(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Simulate Prometheus/Zabbix agent scraping (zero jitter, 15s)."""
    while not stop_event.is_set():
        try:
            await asyncio.sleep(random.uniform(interval_lo, interval_hi))
        except asyncio.CancelledError:
            break

        if stop_event.is_set():
            break

        try:
            async with session.get(
                _TARGETS["metrics_scrape"],
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                _ = await resp.read()
                stats["requests"] += 1
                stats["last_ts"] = datetime.now(timezone.utc).isoformat()
        except Exception as exc:  # noqa: BLE001
            logger.debug("metrics_scrape worker request failed: %s", exc)


async def _worker_dns_keepalive(
    session: aiohttp.ClientSession,
    stats: dict[str, int],
    interval_lo: float,
    interval_hi: float,
    stop_event: asyncio.Event,
) -> None:
    """Simulate rigid DoH (DNS over HTTPS) keepalives (zero jitter, 5s)."""
    headers = {"Accept": "application/dns-json"}
    while not stop_event.is_set():
        try:
            await asyncio.sleep(random.uniform(interval_lo, interval_hi))
        except asyncio.CancelledError:
            break

        if stop_event.is_set():
            break

        try:
            async with session.get(
                _TARGETS["dns_keepalive"],
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=5),
            ) as resp:
                _ = await resp.read()
                stats["requests"] += 1
                stats["last_ts"] = datetime.now(timezone.utc).isoformat()
        except Exception as exc:  # noqa: BLE001
            logger.debug("dns_keepalive worker request failed: %s", exc)


_WORKER_MAP: dict[str, Any] = {
    "websocket": _worker_websocket,
    "slack_heartbeat": _worker_slack_heartbeat,
    "https_longpoll": _worker_https_longpoll,
    "media_stream": _worker_media_stream,
    "ntp_sync": _worker_ntp_sync,
    "metrics_scrape": _worker_metrics_scrape,
    "dns_keepalive": _worker_dns_keepalive,
}


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate benign TLS traffic for false-positive baseline capture."
    )
    parser.add_argument(
        "--profile",
        type=str,
        default="all",
        help="Comma-separated profiles to run: websocket,slack_heartbeat,"
             "https_longpoll,media_stream,ntp_sync,metrics_scrape,dns_keepalive (default: all)",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=300,
        help="Total execution time in seconds (default: 300)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=2,
        help="Number of concurrent workers per profile (default: 2)",
    )
    parser.add_argument(
        "--log-level",
        type=str,
        default="INFO",
        help="Logging level (default: INFO)",
    )
    return parser.parse_args()


def _expand_profiles(profile_str: str) -> list[str]:
    if profile_str.strip().lower() == "all":
        return list(_WORKER_MAP.keys())
    profiles = [p.strip().lower() for p in profile_str.split(",")]
    valid = set(_WORKER_MAP.keys())
    missing = [p for p in profiles if p not in valid]
    if missing:
        raise ValueError(f"Unknown profile(s): {missing}. Valid: {sorted(valid)}")
    return profiles


async def _run(duration: int, concurrency: int, profiles: list[str]) -> dict[str, dict[str, int]]:
    stats: dict[str, dict[str, int]] = {
        p: {"requests": 0, "last_ts": ""} for p in profiles
    }
    stop_event = asyncio.Event()

    # Schedule graceful shutdown on SIGINT / SIGTERM.
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    async with aiohttp.ClientSession() as session:
        tasks: list[asyncio.Task[None]] = []
        for profile in profiles:
            interval_lo, interval_hi = _INTERVAL_RANGES[profile]
            worker_fn = _WORKER_MAP[profile]
            for _ in range(concurrency):
                task = asyncio.create_task(
                    worker_fn(session, stats[profile], interval_lo, interval_hi, stop_event)
                )
                tasks.append(task)

        logger.info(
            "Started %d workers across profiles %s for %ds",
            len(tasks),
            profiles,
            duration,
        )

        try:
            await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True),
                timeout=duration,
            )
        except asyncio.TimeoutError:
            pass
        finally:
            stop_event.set()
            # Give workers a moment to finish in-flight requests.
            await asyncio.sleep(0.5)
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    return stats


def main() -> None:
    args = _parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    try:
        profiles = _expand_profiles(args.profile)
    except ValueError as exc:
        logger.error(str(exc))
        sys.exit(1)

    stats = asyncio.run(_run(args.duration, args.concurrency, profiles))

    print("\n=== Benign Traffic Simulation Summary ===")
    total = 0
    for profile in profiles:
        s = stats[profile]
        print(f"  {profile:20s}  requests={s['requests']:>5}  last_ts={s['last_ts']}")
        total += s["requests"]
    print(f"  {'TOTAL':20s}  requests={total:>5}")
    print("=========================================\n")


if __name__ == "__main__":
    main()
