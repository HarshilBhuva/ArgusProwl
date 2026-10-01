# Phase 4.9.4 Checkpoint

**Date:** 2026-09-02
**Sub-phase:** 4.9.4 — Cardinality Correlation Implementation
**Status:** COMPLETE

---

## Result: VALIDATED — Cardinality Correlation Implemented

### TODO 1 — State invariant audit
**Result:** VERIFIED. `CardinalityState` maintains consistency between the observation deque and the unique-value Counter. Expiration correctly decrements the Counter and removes the key when the count reaches zero. The `test_old_occurrence_expires_but_newer_remains` test confirms that a unique value remains counted until its final observation leaves the window.

### TODO 2 — Bounded-state audit
**Result:** VERIFIED. `CardinalityCorrelationDetector` enforces a maximum number of group keys via LRU eviction. `CardinalityState` enforces a maximum number of observations per group via a bounded `deque`. The timespan is bounded by the sliding window. Contributing event IDs are bounded to 50, and sample values in metadata are bounded to 5.

### TODO 3 — Trigger/re-arm edge cases
**Result:** VERIFIED. Added `test_old_occurrence_expires_but_newer_remains` to ensure that an old occurrence expiring does not prematurely remove a unique value if a newer occurrence exists. Other edge cases (exact boundary, re-arm, duplicate values) were already covered and verified.

### TODO 4 — DetectionResult audit
**Result:** VERIFIED. `DetectionResult` is used unchanged. `event_id` is the threshold-triggering event. Contributing IDs and evidence are deterministic and bounded.

### TODO 5 — Replay integration test
**Result:** VERIFIED. Added `test_semantic_replay_sequence` to `TestCardinalityReplay` to prove that the cardinality detector works through `DetectionManager.process_event()` and that replay receives the detector through normal registration with fresh state.

### TODO 6 — Regression
**Result:** PASSED. All 1158 tests pass. No whitespace errors.

---

## Files Changed

| File | Change |
|------|--------|
| `app/detection/detectors/cardinality_state.py` | Created. Bounded state for cardinality correlation. |
| `app/detection/detectors/cardinality_correlation.py` | Created. Detector for cardinality correlation. |
| `app/detection/rule_loader.py` | Added `CardinalityCorrelationDetector` registration and validation. |
| `tests/test_cardinality_correlation.py` | Created. Tests for state, detector, and replay integration. |

## Tests Run

```
.venv/bin/pytest -q tests/test_cardinality_correlation.py tests/test_rule_loader.py
25 passed in 0.29s

.venv/bin/pytest -q
1158 passed in 8.03s
```

## Audit Checklist

### CardinalityState
* ✅ timestamped observations
* ✅ unique-value counting
* ✅ duplicate values do not increase cardinality
* ✅ duplicate values remain valid observations for expiration
* ✅ sliding-window expiration
* ✅ exact boundary consistent with EventCountState
* ✅ `_triggered` / equivalent re-arm state
* ✅ bounded observations per group
* ✅ thread safety

### CardinalityCorrelationDetector
* ✅ consumes `NormalizedEvent`
* ✅ `observe()` + `detect()` lifecycle
* ✅ configurable `group_by`, `cardinality_field`, `threshold`, `timespan`
* ✅ existing simple filter semantics
* ✅ missing group field handled safely
* ✅ missing/null cardinality value ignored
* ✅ threshold = unique_count >= threshold
* ✅ trigger event is the event causing threshold crossing
* ✅ no repeated trigger while condition remains active
* ✅ re-arm after condition clears
* ✅ bounded group count via LRU
* ✅ bounded per-group state
* ✅ thread safe

### RuleLoader
* ✅ detector registration
* ✅ cardinality parameter parsing
* ✅ validation for correlation type, group_by, cardinality_field, threshold, timespan, filter

---

**PHASE 4.9.4 HARDENING COMPLETE — READY FOR REVIEW**

## Related Documents

- [[PHASE_4_9_6_CHECKPOINT]]
- [[PHASE_4_9_2_CHECKPOINT]]
- [[PHASE_4_9_5_CHECKPOINT]]
