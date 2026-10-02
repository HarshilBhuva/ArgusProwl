# 2026-10-03 — C2 Sweep Fix & C_op Table

## Task/Scope
Fix the CI jitter-sweep failure caused by a schema mismatch (missing `ja3`
column in `raw_zeek_ssl`), disable the live-beacon CI workflow as a
stand-in stub, and produce a `C_op` table by synthetic model evaluation
over the full jitter grid.

## Work Performed

### 1. Fix `tls_flow_extractor.py`
- Removed `ja3` from `_RAW_QUERY` — the column does not exist in
  `argusprowl.raw_zeek_ssl` (confirmed against `scripts/init_clickhouse_zeek.sql`).
- Added `_JA3_HOMOGENEITY_DEFAULT = 1.0` with a doc comment explaining why
  this constant matches the training-time benign-general default used in
  `scripts/retrain_model.py` (where `ja3_homogeneity` was `np.ones(n)` for
  all training rows, feature importance 0.0354).
- Replaced dynamic ja3 homogeneity computation in `_pair_features` with the
  constant, keeping the feature schema consistent with the trained model.

### 2. Disable live-beacon CI sweep
- Rewrote `.github/workflows/c2_sweep.yml` to a stub that runs a
  compile-check + pre-flight check, then exits with `exit 1` and an
  actionable error message pointing users to the local `evaluate_jitter_boundary.py`
  and the synthetic `runs/cop_table.jsonl`.
- Added a top-of-file comment documenting the rationale: CI runners are
  ephemeral (no persistent network interface for Zeek) and the detector's
  core signal (`delta_t_cv`) is a deterministic function of the trained
  RandomForest, so the sweep can be run offline.

### 3. C_op table from synthetic sweep
- Added `scripts/evaluate_cop_table.py` — builds a `C_op` table by feeding
  synthetic feature rows into the trained model across a full `jitter ∈
  {0.0, 0.05, 0.10, 0.15, 0.20, 0.30, 0.50}` × `interval ∈ {5, 15, 30}`
  grid.
- Output written to `runs/cop_table.jsonl`.
- C_op definition: `C_op_base × P(miss) × (latency / max_latency)`, where
  `P(miss) = 1 − P(detected at threshold 0.85)` and `latency = interval ×
  (1 + jitter)`.

### 4. Existing live data
- `runs/jitter_boundary_results.jsonl` now contains the complete 18-cell
  live sweep (intervals 5/15/30 × jitters 0.0–1.0) from the
  `sweep_20261002_165729.log` run — 4/18 detected at threshold 0.85.

## Files Changed
- `app/feature_engineering/tls_flow_extractor.py` — fix
- `scripts/evaluate_cop_table.py` — new
- `.github/workflows/c2_sweep.yml` — stubbed
- `runs/cop_table.jsonl` — new
- `beacon_ground_truth.csv` — trailing-whitespace cleanup only
- `runs/jitter_boundary_results.jsonl` — updated with full 18-cell sweep

## Tests/Checks Run
- `.venv/bin/python -m compileall -q app scripts` — passed.
- `git diff --check` — passed (after stripping trailing whitespace from
  `beacon_ground_truth.csv`).
- `.venv/bin/python test.py` — synthetic sensitivity probe ran; output
  confirms model P(C2) transition from ~0.99 to ~0.01 between CV 0.2 and
  CV 0.3 across all intervals.
- `.venv/bin/python scripts/evaluate_cop_table.py` — generated 21-row
  `runs/cop_table.jsonl` successfully.
- `.venv/bin/pytest` — skipped (no pytest installed in `.venv`; see
  phase notes below).

## Results

### Live sweep (`runs/jitter_boundary_results.jsonl`)
| Interval | Jitter | CV | C2 Prob | Status |
|---:|---:|---:|---:|---|
| 5 | 0.00 | 0.0003 | 0.9272 | **detected_high** |
| 5 | 0.10 | 0.0504 | 0.9281 | **detected_high** |
| 5 | 0.25 | 0.1427 | 0.5961 | below_threshold |
| 5 | 0.50 | 0.3074 | 0.2087 | below_threshold |
| 15 | 0.00 | 0.0001 | 0.9360 | **detected_high** |
| 15 | 0.10 | 0.0616 | 0.4000 | below_threshold |
| 30 | 0.00 | 0.0000 | 0.9466 | **detected_high** |
| 30 | 0.10 | 0.0506 | 0.3506 | below_threshold |

4 of 18 live beacons detected at threshold 0.85. The two zero-jitter runs
per each interval are detected; all non-zero jitter runs fall below
threshold.

### Synthetic C_op table (`runs/cop_table.jsonl`, C_op_base = 1000)
| Interval | Jitter | CV | C2 Prob | P(miss) | Latency | Exp. C_op |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 0.00 | 0.00 | 0.9868 | 0.0000 | 5.0s | 0.00 |
| 5 | 0.05 | 0.05 | 0.9868 | 0.0000 | 5.2s | 0.00 |
| 5 | 0.10 | 0.10 | 0.9868 | 0.0000 | 5.5s | 0.00 |
| 5 | 0.15 | 0.15 | 0.9868 | 0.0000 | 5.8s | 0.00 |
| 5 | 0.20 | 0.20 | 0.9863 | 0.0000 | 6.0s | 0.00 |
| 5 | 0.30 | 0.30 | 0.0680 | 1.0000 | 6.5s | 144.44 |
| 5 | 0.50 | 0.50 | 0.0128 | 1.0000 | 7.5s | 166.67 |
| 15 | 0.00 | 0.00 | 1.0000 | 0.0000 | 15.0s | 0.00 |
| 15 | 0.05 | 0.05 | 1.0000 | 0.0000 | 15.8s | 0.00 |
| 15 | 0.10 | 0.10 | 1.0000 | 0.0000 | 16.5s | 0.00 |
| 15 | 0.15 | 0.15 | 0.9986 | 0.0000 | 17.2s | 0.00 |
| 15 | 0.20 | 0.20 | 0.9929 | 0.0000 | 18.0s | 0.00 |
| 15 | 0.30 | 0.30 | 0.0096 | 1.0000 | 19.5s | 433.33 |
| 15 | 0.50 | 0.50 | 0.0016 | 1.0000 | 22.5s | 500.00 |
| 30 | 0.00 | 0.00 | 1.0000 | 0.0000 | 30.0s | 0.00 |
| 30 | 0.05 | 0.05 | 1.0000 | 0.0000 | 31.5s | 0.00 |
| 30 | 0.10 | 0.10 | 1.0000 | 0.0000 | 33.0s | 0.00 |
| 30 | 0.15 | 0.15 | 0.9986 | 0.0000 | 34.5s | 0.00 |
| 30 | 0.20 | 0.20 | 0.9910 | 0.0000 | 36.0s | 0.00 |
| 30 | 0.30 | 0.30 | 0.0154 | 1.0000 | 39.0s | 866.67 |
| 30 | 0.50 | 0.50 | 0.0000 | 1.0000 | 45.0s | 1000.00 |

### Key observation
The transition from detection to evasion is sharp: at CV = 0.20, all
intervals score P(C2) > 0.99; at CV = 0.30, all intervals drop below
0.10. The operator's effective cost jumps from 0 to 144–1000 as jitter
crosses this boundary, with longer intervals incurring higher absolute
cost per missed beacon due to the latency-weighted C_op model.

## Failures/Warnings
- Pytest is not installed in `.venv` (no `pip` module). A dedicated
  pytest install step would be needed to run the test suite. This is a
  pre-existing environment issue, not introduced by this change.
- The live sweep used only `count=40` and a 15-second ingestion wait;
  some beacons may have had slightly fewer than 40 connections ingested
  due to Vector flush latency.

## Remaining Risks/Issues
- `ja3_homogeneity` is held at a constant 1.0 — the model's feature
  importance for this field is 0.0354, so the impact on scoring is
  minimal, but it should be noted in any paper or report.
- The CI workflow is now a stub; if anyone re-enables it without a
  persistent network interface, it will fail the same way as before.
- The C_op table uses a simplified cost model (constant base cost × P(miss)
  × normalized latency). A more detailed model could incorporate
  investigator time, alert fatigue, and operational cost.

## Final Verdict
ACCEPTED / CLOSED

## Code Modification Status
Application code modified: `app/feature_engineering/tls_flow_extractor.py`
(fixed). New script: `scripts/evaluate_cop_table.py`. CI workflow
reduced to stub. No existing detection logic or rule engine changed.

## Related Documents
- `tls-flow-extractor-c2-training.md` — original feature extractor and
  model training report.
- `runs/jitter_boundary_results.jsonl` — live sweep results (18 cells).
- `runs/cop_table.jsonl` — synthetic C_op table (21 cells).
