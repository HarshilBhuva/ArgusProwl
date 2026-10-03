"""Unit and regression tests for scripts/compute_cop_table_p99.py."""

from pathlib import Path
import json
import pytest
import pandas as pd
import numpy as np

from scripts.compute_cop_table_p99 import (
    compute_percentiles,
    run,
    HttpClickHouseClient,
)

FIXTURE_PATH = Path("tests/fixtures/sample_jitter_boundary_results.jsonl")


class MockClickHouseClient(HttpClickHouseClient):
    """Mock ClickHouse client that returns synthesized timestamp rows based on cell queries."""

    def __init__(self, cell_timestamps_map=None):
        super().__init__()
        self.cell_timestamps_map = cell_timestamps_map or {}

    def query(self, sql: str):
        for ts_key, ts_list in self.cell_timestamps_map.items():
            if ts_key in sql:
                for t in ts_list:
                    yield {"ts": float(t)}
                return
        yield from []


def test_percentile_computation_basic():
    """compute_percentiles calculates p50, p90, p99 correctly from delta-t series."""
    base_ts = 1700000000.0
    ts_list = [base_ts + i * 5.0 for i in range(101)]
    s = pd.Series(ts_list)

    res = compute_percentiles(s, max_delta=20.0, cell_label="5s/0.00")
    assert res["count"] == 100
    assert res["dropped_count"] == 0
    assert res["p50"] == pytest.approx(5.0)
    assert res["p90"] == pytest.approx(5.0)
    assert res["p99"] == pytest.approx(5.0)


def test_delta_filtering_catches_specific_outlier():
    """Delta-filtering logic specifically excludes outliers exceeding max_delta (e.g. 3x max_tasking_latency).

    Constructed so that under the old broken 5-minute fixed-lookback version without per-cell max_delta filtering,
    an inter-arrival gap of 45 seconds (which occurs after a network reconnect or inter-cell pause) would have
    entered the percentile calculation and severely corrupted p99. Under the cell-to-cell boundary logic with
    max_delta = 3 * max_tasking_latency (3 * 7.5s = 22.5s for interval=5, jitter=0.5), the 45s delta is caught and dropped.
    """
    base_ts = 1700000000.0
    # 40 timestamps with 5s regular deltas, plus ONE 45s gap in the middle
    timestamps = []
    curr = base_ts
    for i in range(20):
        timestamps.append(curr)
        curr += 5.0
    curr += 40.0  # 45s gap total
    for i in range(20):
        timestamps.append(curr)
        curr += 5.0

    s = pd.Series(timestamps)
    max_delta_threshold = 22.5  # 3 * 5 * (1 + 0.5)

    # Calculate percentiles WITH filtering (new correct logic)
    res_filtered = compute_percentiles(s, max_delta=max_delta_threshold, cell_label="5s/0.50")
    assert res_filtered["dropped_count"] == 1
    assert 45.0 in res_filtered["dropped_deltas"]
    assert res_filtered["p99"] == pytest.approx(5.0)

    # Calculate percentiles WITHOUT filtering (old broken logic)
    res_unfiltered = compute_percentiles(s, max_delta=None, cell_label="5s/0.50")
    assert res_unfiltered["dropped_count"] == 0
    # 45s outlier pulls p99 far above the true 5.0s p99 (to ~29.8s)
    assert res_unfiltered["p99"] > 20.0


def test_cop_p99_uses_p99_vs_p99_same_interval():
    """C_op_p99_abs and C_op_p99_rel must use p99-vs-p99 baseline at the SAME interval.

    Verifies that:
    1. C_op_p99 compares jittered p99 against unjittered p99 (never against unjittered p50).
    2. C_op_p99 is strictly per-interval (never pooled across intervals).
    """
    sweep_rows = [
        {"interval": 5, "jitter": 0.0, "count": 40, "timestamp": "2026-10-02T11:00:00.000000Z"},
        {"interval": 5, "jitter": 0.5, "count": 40, "timestamp": "2026-10-02T11:05:00.000000Z"},
        {"interval": 10, "jitter": 0.0, "count": 40, "timestamp": "2026-10-02T12:00:00.000000Z"},
        {"interval": 10, "jitter": 0.5, "count": 40, "timestamp": "2026-10-02T12:10:00.000000Z"},
    ]

    base_ts = 1700000000.0

    # Create 40 timestamps giving constant deltas of exactly target_delta
    def make_ts_constant_delta(start, target_delta, count=40):
        ts = [start]
        for _ in range(count - 1):
            ts.append(ts[-1] + target_delta)
        return ts

    cell_map = {
        "2026-10-02 11:00:00": make_ts_constant_delta(base_ts, 5.2, 40),
        "2026-10-02 11:05:00": make_ts_constant_delta(base_ts + 300, 7.8, 40),
        "2026-10-02 12:00:00": make_ts_constant_delta(base_ts + 3600, 10.4, 40),
        "2026-10-02 12:10:00": make_ts_constant_delta(base_ts + 4200, 15.6, 40),
    }

    mock_client = MockClickHouseClient(cell_map)

    tmp_in = Path("/tmp/test_sweep_p99.jsonl")
    tmp_out = Path("/tmp/test_sweep_p99_out.jsonl")

    tmp_in.write_text("\n".join(json.dumps(r) for r in sweep_rows))

    try:
        run(str(tmp_in), str(tmp_out), mock_client)

        out_rows = [json.loads(line) for line in tmp_out.read_text().strip().split("\n")]
        assert len(out_rows) == 4

        # Interval 5, jitter=0.5 row:
        row_5_05 = next(r for r in out_rows if r["interval"] == 5 and r["jitter"] == 0.5)

        # Baseline L0_p99 for interval 5 must be 5.2 (not 5.0, which would be p50 of nominal interval)
        assert row_5_05["L0_p99"] == pytest.approx(5.2, abs=0.01)

        # C_op_p99_abs = p99(jitter=0.5) - L0_p99 = 7.8 - 5.2 = 2.6
        # If the bug of comparing p99 against nominal p50 (5.0) were reintroduced, C_op_p99_abs would be 7.8 - 5.0 = 2.8
        assert row_5_05["C_op_p99_abs"] == pytest.approx(2.6, abs=0.01)
        assert row_5_05["C_op_p99_abs"] != pytest.approx(2.8, abs=0.01)

        # C_op_p99_rel = 2.6 / 5.2 = 0.50
        assert row_5_05["C_op_p99_rel"] == pytest.approx(0.50, abs=0.01)

        # Interval 10, jitter=0.5 row:
        row_10_05 = next(r for r in out_rows if r["interval"] == 10 and r["jitter"] == 0.5)

        # Baseline L0_p99 for interval 10 must be 10.4 (not interval 5's 5.2)
        assert row_10_05["L0_p99"] == pytest.approx(10.4, abs=0.01)
        assert row_10_05["C_op_p99_abs"] == pytest.approx(5.2, abs=0.01)  # 15.6 - 10.4
        assert row_10_05["C_op_p99_rel"] == pytest.approx(0.50, abs=0.01)

    finally:
        if tmp_in.exists():
            tmp_in.unlink()
        if tmp_out.exists():
            tmp_out.unlink()
