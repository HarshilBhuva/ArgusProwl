#!/usr/bin/env python3
"""Compute tail-latency-based C_op from empirical p99 inter-arrival times.

Queries ClickHouse for raw Zeek SSL records per sweep cell, calculates
percentiles of inter-arrival times, and derives relative C_op.

Usage:
    .venv/bin/python scripts/compute_cop_table_p99.py
"""
import argparse
import json
import sys
from pathlib import Path
import pandas as pd
from typing import Any, Iterable, Mapping

import urllib.parse
import urllib.request

DEFAULT_INPUT = "runs/jitter_boundary_results.jsonl"
DEFAULT_OUTPUT = "runs/cop_table_p99_verified.jsonl"
CH_TIMEOUT = 10


class HttpClickHouseClient:
    def __init__(self, host="http://localhost:8123", db="argusprowl"):
        self.host = host
        self.db = db

    def query(self, sql: str) -> Iterable[Mapping[str, Any]]:
        params = urllib.parse.urlencode({"database": self.db, "default_format": "JSONEachRow"})
        url = f"{self.host}/?{params}"
        req = urllib.request.Request(url, data=sql.encode("utf-8"), method="POST")
        with urllib.request.urlopen(req, timeout=CH_TIMEOUT) as r:
            lines = r.read().decode("utf-8").strip().split("\n")
            for line in lines:
                if line:
                    yield json.loads(line)


def get_raw_zeek_for_cell(client: HttpClickHouseClient, ts_start: str, ts_end: str) -> pd.DataFrame:
    """Query raw Zeek SSL records between two timestamps, returning a DataFrame.

    Returns an empty DataFrame with a 'ts' column if no rows match,
    so downstream code can rely on the column always existing.
    """
    sql = f"""
    SELECT toUnixTimestamp64Milli(ts) / 1000.0 AS ts
    FROM argusprowl.raw_zeek_ssl
    WHERE ts >= toDateTime64('{ts_start}', 6, 'UTC')
      AND ts <= toDateTime64('{ts_end}', 6, 'UTC')
    ORDER BY ts
    """
    rows = list(client.query(sql))
    return pd.DataFrame(rows, columns=["ts"]) if not rows else pd.DataFrame(rows)


def compute_percentiles(timestamps: pd.Series, max_delta: float = None, cell_label: str = "") -> dict[str, float]:
    """Compute percentiles from timestamps, optionally filtering out large deltas.

    Args:
        timestamps: Sorted timestamp series.
        max_delta: If provided, drop any delta exceeding this value.
        cell_label: Label for diagnostic output.

    Returns:
        Dict with p50, p90, p99, max, count, dropped_count, dropped_deltas.
    """
    if len(timestamps) < 2:
        return {"p50": 0.0, "p90": 0.0, "p99": 0.0, "max": 0.0,
                "count": len(timestamps), "dropped_count": 0, "dropped_deltas": []}

    deltas = timestamps.diff().dropna()
    pre_count = len(deltas)

    dropped_deltas = []
    if max_delta is not None:
        mask = deltas <= max_delta
        dropped = deltas[~mask]
        if len(dropped) > 0:
            dropped_deltas = sorted(dropped.tolist(), reverse=True)
            print(f"  DROPPED {len(dropped)} deltas > {max_delta:.1f}s for {cell_label}: {[f'{d:.1f}s' for d in dropped_deltas[:5]]}{'...' if len(dropped) > 5 else ''}")
            deltas = deltas[mask]

    return {
        "p50": float(deltas.quantile(0.5)) if len(deltas) > 0 else 0.0,
        "p90": float(deltas.quantile(0.9)) if len(deltas) > 0 else 0.0,
        "p99": float(deltas.quantile(0.99)) if len(deltas) > 0 else 0.0,
        "max": float(deltas.max()) if len(deltas) > 0 else 0.0,
        "count": pre_count,
        "dropped_count": len(dropped_deltas),
        "dropped_deltas": dropped_deltas
    }


def run(input_path: str, output_path: str, client: HttpClickHouseClient) -> None:
    """Core logic — separated from arg parsing so tests can inject a fake client."""
    with open(input_path, "r") as f:
        sweep_data = [json.loads(line) for line in f]

    # Group by interval
    groups: dict = {}
    for r in sweep_data:
        iv = r["interval"]
        groups.setdefault(iv, []).append(r)

    all_enriched = []
    print("| Interval | Jitter | p99_latency | C_op_p99_abs | C_op_p99_rel | Count |")
    print("|---:|---:|---:|---:|---:|---:|")

    for iv, cells in groups.items():
        iv_cells = sorted(cells, key=lambda r: float(r["jitter"]))

        baseline_cell = next((c for c in iv_cells if float(c["jitter"]) == 0.0), None)
        if not baseline_cell:
            print(f"WARNING: No jitter=0.0 baseline found for interval {iv}s", file=sys.stderr)
            continue

        baseline_stats: dict = {}
        cell_stats: dict = {}
        for c in iv_cells:
            jitter = float(c["jitter"])
            count = c["count"]
            ts_start_cell = pd.to_datetime(c["timestamp"])

            # Cell duration: interval × count beacons
            cell_duration = iv * count
            ts_end_cell = ts_start_cell + pd.Timedelta(seconds=cell_duration)

            # Threshold: 3× max_tasking_latency to remove cross-boundary contamination
            max_tasking_latency = iv * (1 + jitter)
            max_delta_threshold = 3 * max_tasking_latency

            df_c = get_raw_zeek_for_cell(
                client,
                ts_start_cell.strftime("%Y-%m-%d %H:%M:%S.%f"),
                ts_end_cell.strftime("%Y-%m-%d %H:%M:%S.%f"),
            )

            cell_label = f"{iv}s/{jitter:.2f}"
            c_stats = compute_percentiles(df_c["ts"], max_delta=max_delta_threshold, cell_label=cell_label)
            c_stats["ts_start"] = ts_start_cell
            c_stats["ts_end"] = ts_end_cell
            c["stats"] = c_stats
            cell_stats[jitter] = c_stats

            if jitter == 0.0:
                baseline_stats = c_stats

        if baseline_stats["count"] < 35:
            print(f"WARNING: Low sample count ({baseline_stats['count']}) for {iv}s baseline", file=sys.stderr)

        L0_p99 = baseline_stats["p99"]

        for c in iv_cells:
            jitter = float(c["jitter"])
            c_stats = cell_stats[jitter]

            if c_stats["count"] < 35:
                print(f"WARNING: Low sample count ({c_stats['count']}) for {iv}s, {jitter} jitter", file=sys.stderr)

            cop_abs = c_stats["p99"] - L0_p99
            cop_rel = cop_abs / L0_p99 if L0_p99 else 0.0

            enriched_row = {**c, **c_stats, "L0_p99": L0_p99, "C_op_p99_abs": cop_abs, "C_op_p99_rel": cop_rel}
            all_enriched.append(enriched_row)

            print(f"| {iv} | {jitter:.2f} | {c_stats['p99']:.4f} | {cop_abs:.4f} | {cop_rel:.4f} | {c_stats['count']} |")

    with open(output_path, "w") as f:
        for r in all_enriched:
            f.write(json.dumps(r, default=str) + "\n")
    print(f"Wrote {len(all_enriched)} records to {output_path}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default=DEFAULT_INPUT)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    run(args.input, args.output, HttpClickHouseClient())


if __name__ == "__main__":
    main()
