#!/usr/bin/env python3
"""Compute the C_op table exclusively from real sweep data.

Reads runs/jitter_boundary_results.jsonl directly — one JSON object per line,
18 rows (3 intervals × 6 jitter levels). No model load, no predict_proba,
no synthetic feature reconstruction. Every number traces to a field already
present in the sweep output.

C_op calculation per interval group:
  L_0 = delta_t_mean of the jitter=0.0 baseline row for that interval
  C_op_abs = delta_t_mean(row) - L_0
  C_op_rel = (delta_t_mean(row) - L_0) / L_0

Usage:
    .venv/bin/python scripts/compute_cop_table.py
    .venv/bin/python scripts/compute_cop_table.py --input runs/jitter_boundary_results.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_INPUT = "runs/jitter_boundary_results.jsonl"
DEFAULT_OUTPUT = "runs/cop_table_verified.jsonl"


def load_sweep(path: Path) -> list[dict]:
    if not path.exists():
        print(f"ERROR: input file not found: {path}", file=sys.stderr)
        sys.exit(1)
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    return rows


def validate_row(row: dict, idx: int) -> None:
    """Exit non-zero if any required field is null/missing."""
    for field in ("interval", "jitter", "delta_t_mean", "delta_t_cv", "c2_probability", "detected_085"):
        val = row.get(field)
        if val is None:
            print(
                f"ERROR: row {idx} (interval={row.get('interval')}, jitter={row.get('jitter')}) "
                f"has null/missing field '{field}'",
                file=sys.stderr,
            )
            sys.exit(1)


def groups_by_interval(rows: list[dict]) -> dict[int, list[dict]]:
    out: dict[int, list[dict]] = {}
    for r in rows:
        iv = int(r["interval"])
        out.setdefault(iv, []).append(r)
    # Sort each group by jitter ascending.
    for iv in out:
        out[iv].sort(key=lambda r: float(r["jitter"]))
    return out


def print_table(
    interval: int,
    baseline_mean: float,
    cells: list[dict],
) -> list[dict]:
    """Print the per-interval table and return enriched row dicts for JSONL output."""
    print(f"\n## Interval = {interval}s  (L_0 = {baseline_mean:.4f}s)")
    print("| jitter | cv | c2_prob | detected_085 | C_op_abs | C_op_rel |")
    print("|---:|---:|---:|---:|---:|---:|")
    enriched: list[dict] = []
    for r in cells:
        cv = float(r["delta_t_cv"])
        mean = float(r["delta_t_mean"])
        cop_abs = mean - baseline_mean
        cop_rel = cop_abs / baseline_mean if baseline_mean else 0.0
        print(
            f"| {float(r['jitter']):.2f} "
            f"| {cv:.4f} "
            f"| {float(r['c2_probability']):.4f} "
            f"| {r['detected_085']} "
            f"| {cop_abs:.4f} "
            f"| {cop_rel:.4f} |"
        )
        enriched.append({
            "interval": interval,
            "jitter": float(r["jitter"]),
            "delta_t_mean": mean,
            "delta_t_cv": cv,
            "c2_probability": float(r["c2_probability"]),
            "detected_085": r["detected_085"],
            "L_0": baseline_mean,
            "C_op_abs": cop_abs,
            "C_op_rel": cop_rel,
            "timestamp": r.get("timestamp"),
        })
    return enriched


def find_boundary_crossing(cells: list[dict]) -> float | None:
    """Return the jitter value where detected_085 flips from True→False.

    If no flip occurs, return None.
    """
    prev = None
    for r in cells:
        curr = bool(r["detected_085"])
        if prev is True and curr is False:
            return float(r["jitter"])
        prev = curr
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="C_op table from real sweep data")
    parser.add_argument("--input", default=DEFAULT_INPUT)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    path = Path(args.input)
    rows = load_sweep(path)
    print(f"Loaded {len(rows)} rows from {path}")

    # Validate every row.
    for idx, r in enumerate(rows, start=1):
        validate_row(r, idx)

    groups = groups_by_interval(rows)

    print("\n## C_op Table (from real sweep data)")
    boundary_crossings: dict[int, float | None] = {}
    all_enriched: list[dict] = []

    for interval in sorted(groups.keys()):
        cells = groups[interval]
        # Find jitter=0.0 baseline.
        baseline = next((r for r in cells if float(r["jitter"]) == 0.0), None)
        if baseline is None:
            print(f"ERROR: no jitter=0.0 baseline row found for interval={interval}", file=sys.stderr)
            sys.exit(1)
        L0 = float(baseline["delta_t_mean"])
        boundary_crossings[interval] = find_boundary_crossing(cells)
        enriched = print_table(interval, L0, cells)
        all_enriched.extend(enriched)

    # Summary: detection-boundary crossing points.
    print("\n## Detection-Boundary Crossing (first jitter where detected_085 → false)")
    print("| Interval | Crossing Jitter |")
    print("|---:|---:|")
    for interval in sorted(boundary_crossings):
        crossing = boundary_crossings[interval]
        crossing_s = f"{crossing:.2f}" if crossing is not None else "never"
        print(f"| {interval} | {crossing_s} |")
    print()

    # Write enriched rows to JSONL.
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for row in all_enriched:
            fh.write(json.dumps(row) + "\n")
    print(f"Wrote {len(all_enriched)} records to {out_path}")


if __name__ == "__main__":
    main()
