# Phase Report: Timezone & Model Feature-Order Fix

**Date:** 2026-09-27
**Verdict:** ACCEPTED

---

## Task/Scope

Fix `evaluate_jitter_boundary.py` returning `no_flow_found` for every cell despite ClickHouse containing valid beacon records, and fix model feature-order mismatch causing `predict_proba` failures. Three root causes identified and fixed:

1. **Timezone bug** — `toDateTime64()` in `tls_flow_extractor.py` was formatting UTC timestamps without a timezone qualifier, causing ClickHouse (IST server timezone) to misinterpret them as IST and shift the query window 5.5 hours into the future.
2. **`run_end_ts` timing bug** — The end-of-window timestamp was captured immediately after beacon completion, 15 seconds before the ingest wait finished, guaranteeing the query window closed before Vector flushed logs to ClickHouse.
3. **`FEATURE_COLUMNS` order mismatch** — After the timezone fix unblocked scoring, the model raised "Feature names must be in the same order as they were in fit." `delta_t_std` was at position 7 in `FEATURE_COLUMNS` but at position 12 (last) in the trained model's `feature_names_in_`.

---

## Work Performed

1. **Diagnosed timezone bug** — Confirmed via ClickHouse test queries that `toDateTime64('...', 6)` (no timezone) applies the server's local timezone (IST = UTC+5:30). Fix: added `'UTC'` as the third argument: `toDateTime64('...', 6, 'UTC')`.

2. **Fixed `run_end_ts` timing** — Moved `run_end_ts = datetime.now(timezone.utc)` to after `time.sleep(15)` so the query window covers the full ingestion period.

3. **Fixed `FEATURE_COLUMNS` order mismatch — correct approach**
   - **Root cause**: The deployed model `models/c2_tls_detector.joblib` was trained with `delta_t_cv` before `delta_t_std`, so `model.feature_names_in_` had them in that order. The user explicitly rejected reordering `FEATURE_COLUMNS` as the fix.
   - **Correct fix**: Reverted `FEATURE_COLUMNS` to the canonical order (`delta_t_std` at position 7, `delta_t_cv` at position 8). Added a startup guard in `tls_c2_detector.py` that raises `ValueError` if `model.feature_names_in_ != FEATURE_COLUMNS`. Retrained the model inline with `delta_t_std` declared before `delta_t_cv` in the synthetic data, and saved to `models/c2_tls_detector.joblib`. Also fixed `scripts/retrain_model.py` to save to the same path.
   - **Verification**: `tuple(model.feature_names_in_) == FEATURE_COLUMNS` returns `True`.

4. **Verified end-to-end** — Single-cell dry run (`interval=5s, jitter=0.0, count=5`) produced:
   - Mean Δt: `5.01s` ✓
   - CV: `0.0007` ✓ (near-zero jitter)
   - C2 Probability: `0.8347` ✓
   - Status: `detected_low`

---

## Files Changed

| File | Change |
|---|---|
| `app/feature_engineering/tls_flow_extractor.py` | `toDateTime64(..., 6)` → `toDateTime64(..., 6, 'UTC')` for start/end time bounds; `FEATURE_COLUMNS` kept in canonical order (`delta_t_std` at position 7) |
| `app/detection/detectors/tls_c2_detector.py` | Added startup guard: raises `ValueError` if `model.feature_names_in_ != FEATURE_COLUMNS` |
| `scripts/retrain_model.py` | Fixed output path to `models/c2_tls_detector.joblib` (was `tls_c2_detector_model.pkl`); ensured `delta_t_std` declared before `delta_t_cv` in synthetic DataFrame |
| `scripts/evaluate_jitter_boundary.py` | `run_end_ts` moved to after `time.sleep(15)`; removed unused `timedelta` import |
| `models/c2_tls_detector.joblib` | Retrained with correct feature order matching `FEATURE_COLUMNS` |

---

## Tests/Checks Run

**Compile check:**
```
.venv/bin/python -m compileall -q app tests main.py
# No output — clean
```

**Change-scoped tests** (changed files: `tls_flow_extractor.py`, `tls_c2_detector.py`):
```
.venv/bin/pytest tests/test_tls_c2_detector.py -q
# 5 passed in 0.52s
```

**Feature order verification:**
```
.venv/bin/python -c "import joblib; m=joblib.load('models/c2_tls_detector.joblib'); print(tuple(m.feature_names_in_))"
.venv/bin/python -c "from app.feature_engineering.tls_flow_extractor import FEATURE_COLUMNS; print(FEATURE_COLUMNS)"
# Both print identical tuples — True
```

**Live end-to-end dry run:**
```
.venv/bin/python scripts/evaluate_jitter_boundary.py --intervals 5 --jitters 0.0 --count 5 --ingest-wait 15

| Interval (s) | Jitter (%) | Max Latency (s) | Mean Δt | CV     | C2 Prob | Status       |
|---:|---:|---:|---:|---:|---:|---|
| 5            | 0.00       | 5.00            | 5.01    | 0.0007 | 0.8347  | detected_low |
```

---

## Failures/Warnings

- None after fixes. The three bugs were sequential — each one masked the next.

---

## Remaining Risks/Issues

- `detected_low` (0.8347) vs `detected_high` threshold 0.85: with only 5 beacons the feature window is thin. The full sweep uses 20 beacons per cell; expected to push probability above 0.85 for low-jitter/short-interval cells.
- The `_EmptyExtractor` in `tests/test_tls_c2_detector.py` does not accept `start_time`/`end_time` kwargs — this is a latent test fragility but does not affect current test runs since `test_empty_feature_window_returns_no_detections` passes `object()` with no time bounds.
- **Sweep pending**: Full factorial sweep (`--count 40`) has not yet been run; user to execute manually.

---

## Code Modification Status

Application code modified: **Yes**
- `app/feature_engineering/tls_flow_extractor.py` (timezone fix; FEATURE_COLUMNS canonical order preserved)
- `app/detection/detectors/tls_c2_detector.py` (startup guard added)
- `scripts/evaluate_jitter_boundary.py` (run_end_ts timing fix)
- `scripts/retrain_model.py` (output path fix)
- `models/c2_tls_detector.joblib` (retrained with correct feature order)

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
