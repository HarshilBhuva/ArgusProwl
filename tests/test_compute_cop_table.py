"""Unit and regression tests for scripts/compute_cop_table.py."""

from pathlib import Path
import json
import pytest

from scripts.compute_cop_table import (
    load_sweep,
    validate_row,
    groups_by_interval,
    print_table,
    find_boundary_crossing,
)

FIXTURE_PATH = Path("tests/fixtures/sample_jitter_boundary_results.jsonl")


def test_baseline_cop_is_zero():
    """Baseline jitter=0.0 row must always compute to C_op_abs=0 and C_op_rel=0."""
    rows = load_sweep(FIXTURE_PATH)
    groups = groups_by_interval(rows)

    for interval, cells in groups.items():
        baseline = next((r for r in cells if float(r["jitter"]) == 0.0), None)
        if baseline is None:
            continue
        L_0 = float(baseline["delta_t_mean"])
        enriched = print_table(interval, L_0, cells)
        baseline_enriched = next(r for r in enriched if r["jitter"] == 0.0)

        assert baseline_enriched["C_op_abs"] == 0.0, (
            f"Interval {interval} baseline C_op_abs must be 0, got {baseline_enriched['C_op_abs']}"
        )
        assert baseline_enriched["C_op_rel"] == 0.0, (
            f"Interval {interval} baseline C_op_rel must be 0, got {baseline_enriched['C_op_rel']}"
        )


def test_cop_relative_formula_hand_calculated():
    """C_op_rel = (delta_t_mean - L_0) / L_0 computed against hand-calculated values."""
    rows = load_sweep(FIXTURE_PATH)
    groups = groups_by_interval(rows)

    # For interval=5:
    #   L_0 = 5.0 (jitter=0.0)
    #   jitter=0.1 row has delta_t_mean=5.1
    #   C_op_abs = 5.1 - 5.0 = 0.1
    #   C_op_rel = 0.1 / 5.0 = 0.02
    cells_5 = groups[5]
    enriched_5 = print_table(5, 5.0, cells_5)
    row_01 = next(r for r in enriched_5 if r["jitter"] == 0.1)

    assert row_01["C_op_abs"] == pytest.approx(0.1, abs=1e-6)
    assert row_01["C_op_rel"] == pytest.approx(0.02, abs=1e-6)

    # jitter=0.5 row has delta_t_mean=6.0
    #   C_op_abs = 6.0 - 5.0 = 1.0
    #   C_op_rel = 1.0 / 5.0 = 0.20
    row_05 = next(r for r in enriched_5 if r["jitter"] == 0.5 and r.get("delta_t_mean") == 6.0)
    assert row_05["C_op_abs"] == pytest.approx(1.0, abs=1e-6)
    assert row_05["C_op_rel"] == pytest.approx(0.20, abs=1e-6)


def test_cross_interval_isolation():
    """A row from one interval must never use another interval's L_0 as its baseline."""
    rows = load_sweep(FIXTURE_PATH)
    groups = groups_by_interval(rows)

    # Interval 5 baseline is 5.0, Interval 10 baseline is 10.0
    cells_5 = groups[5]
    cells_10 = groups[10]

    baseline_5 = next(r for r in cells_5 if float(r["jitter"]) == 0.0)
    baseline_10 = next(r for r in cells_10 if float(r["jitter"]) == 0.0)

    L_0_5 = float(baseline_5["delta_t_mean"])
    L_0_10 = float(baseline_10["delta_t_mean"])

    assert L_0_5 == 5.0
    assert L_0_10 == 10.0

    # If interval=10 jitter=0.5 (delta_t_mean=12.0) accidentally used interval=5's L_0 (5.0),
    # C_op_rel would be (12.0 - 5.0)/5.0 = 1.40 instead of (12.0 - 10.0)/10.0 = 0.20
    enriched_10 = print_table(10, L_0_10, cells_10)
    row_10_05 = next(r for r in enriched_10 if r["jitter"] == 0.5)

    assert row_10_05["C_op_rel"] == pytest.approx(0.20, abs=1e-6)
    assert row_10_05["C_op_rel"] != pytest.approx(1.40, abs=1e-6)
    assert row_10_05["L_0"] == 10.0


def test_missing_required_field_exits_with_specific_error(capsys):
    """Script must exit non-zero and name the specific (interval, jitter) AND missing field in stderr."""
    bad_row = {
        "interval": 5,
        "jitter": 0.5,
        "delta_t_mean": None,  # Missing required field
        "delta_t_cv": 0.3,
        "c2_probability": 0.2,
        "detected_085": False,
        "timestamp": "2026-10-02T11:40:00Z",
    }

    with pytest.raises(SystemExit) as exc_info:
        validate_row(bad_row, idx=7)

    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert "interval=5" in captured.err
    assert "jitter=0.5" in captured.err
    assert "delta_t_mean" in captured.err


def test_missing_c2_probability_field_exits_with_specific_error(capsys):
    """Another required field missing must specifically name that field, not silently default."""
    bad_row = {
        "interval": 10,
        "jitter": 0.25,
        "delta_t_mean": 10.5,
        "delta_t_cv": 0.12,
        "c2_probability": None,  # Missing
        "detected_085": True,
        "timestamp": "2026-10-02T12:05:00Z",
    }

    with pytest.raises(SystemExit) as exc_info:
        validate_row(bad_row, idx=2)

    assert exc_info.value.code != 0
    captured = capsys.readouterr()
    assert "interval=10" in captured.err
    assert "jitter=0.25" in captured.err
    assert "c2_probability" in captured.err


def test_find_boundary_crossing():
    """Boundary crossing is the first jitter where detected_085 flips from True to False."""
    cells = [
        {"jitter": 0.0, "detected_085": True},
        {"jitter": 0.1, "detected_085": True},
        {"jitter": 0.25, "detected_085": False},
        {"jitter": 0.5, "detected_085": False},
    ]
    crossing = find_boundary_crossing(cells)
    assert crossing == 0.25

    cells_all_true = [
        {"jitter": 0.0, "detected_085": True},
        {"jitter": 0.5, "detected_085": True},
    ]
    assert find_boundary_crossing(cells_all_true) is None
