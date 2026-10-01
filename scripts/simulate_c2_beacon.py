#!/usr/bin/env python3
"""Lightweight Python script to simulate TLS C2 beaconing traffic.
Used to generate realistic testing data for the ML flow feature extractor.

A local HTTPS echo server is started automatically on 127.0.0.1:4443 so that
the beacon traffic is network-isolated — no external host is contacted and no
other process on this machine shares the destination IP:port, eliminating
background noise from future Zeek sweeps.
"""

import argparse
import csv
import logging
import os
import random
import ssl
import subprocess
import sys
import tempfile
import textwrap
import time
import urllib.error
import urllib.request

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger(__name__)

_DEFAULT_C2_TARGET = "https://127.0.0.1:4443"

# ---------------------------------------------------------------------------
# Local HTTPS echo server (runs as a subprocess)
# ---------------------------------------------------------------------------

_ECHO_SERVER_SCRIPT = textwrap.dedent("""\
    import http.server, ssl, sys, pathlib, tempfile, os

    host, port = sys.argv[1], int(sys.argv[2])
    certdir = sys.argv[3]
    certfile = os.path.join(certdir, "cert.pem")
    keyfile  = os.path.join(certdir, "key.pem")

    # Generate a self-signed cert if it doesn't already exist.
    if not os.path.exists(certfile):
        import subprocess
        subprocess.check_call([
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", keyfile, "-out", certfile,
            "-days", "1", "-nodes",
            "-subj", "/CN=c2-beacon-echo",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"OK")
        def log_message(self, *_a):
            pass  # silent

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)

    srv = http.server.HTTPServer((host, port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("READY", flush=True)
    srv.serve_forever()
""")

def _start_echo_server(host: str = "127.0.0.1", port: int = 4443) -> subprocess.Popen:
    """Launch a minimal HTTPS echo server as a child process.

    Blocks until the server prints READY.
    """
    certdir = os.path.join(tempfile.gettempdir(), "c2_beacon_echo_certs")
    os.makedirs(certdir, exist_ok=True)

    proc = subprocess.Popen(
        [sys.executable, "-c", _ECHO_SERVER_SCRIPT, host, str(port), certdir],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    # Wait for READY (or crash).
    line = proc.stdout.readline()
    if "READY" not in line:
        proc.kill()
        stderr = proc.stderr.read()
        raise RuntimeError(f"Echo server failed to start: {stderr}")
    logger.info("Local HTTPS echo server running on %s:%d", host, port)
    return proc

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
        # Allow self-signed cert from the local echo server.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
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
        default=_DEFAULT_C2_TARGET,
        help=f"Target URL (default: {_DEFAULT_C2_TARGET})",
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
    parser.add_argument(
        "--no-server",
        action="store_true",
        help="Skip launching the built-in echo server (use if an external target is provided)",
    )

    args = parser.parse_args()

    if not (0.0 <= args.jitter <= 1.0):
        parser.error("Jitter must be between 0.0 and 1.0")

    echo_proc = None
    if not args.no_server and args.target == _DEFAULT_C2_TARGET:
        echo_proc = _start_echo_server()

    try:
        simulate_c2_beacon(
            target=args.target,
            interval=args.interval,
            jitter=args.jitter,
            count=args.count
        )
    finally:
        if echo_proc is not None:
            echo_proc.terminate()
            echo_proc.wait(timeout=5)
            logger.info("Local echo server stopped.")
