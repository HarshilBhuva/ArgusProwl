# Phase 5.1.5 — Baseline State Implementation Report

## 1. Files Changed

| File | Change |
|------|--------|
| `app/behavior/baseline.py` | **NEW** — BaselineClassification enum, BaselineClassificationResult, BaselineMaturityState |
| `app/behavior/__init__.py` | Modified — Added baseline exports |
| `app/behavior/entity_behavior_service.py` | Modified — Added baseline classification methods, maturity state machine, timestamp clamping |
| `app/models/configuration.py` | Modified — Added BaselineConfig dataclass |
| `app/config/config_manager.py` | Modified — Added baseline config loading |
| `config/default.yaml` | Modified — Added baseline configuration section |
| `tests/test_baseline_classification.py` | **NEW** — 29 comprehensive baseline tests |
| `tests/test_entity_behavior_service.py` | Fixed — Timestamp in test_maturity_warming (pre-existing flaky test) |

**Summary**: 2 new files, 6 modified files, ~525 net additions

## 2. Baseline State Implementation

### BaselineClassification Enum
Five explicit classification states:
- `BASELINE_UNAVAILABLE` — No profile exists for this entity-field
- `BASELINE_WARMING` — Profile exists but is not yet mature
- `BASELINE_NEW_VALUE` — Value has never been seen in this profile
- `BASELINE_RARE_VALUE` — Value exists but historical count ≤ rare_threshold
- `BASELINE_ESTABLISHED` — Value exists, count > rare_threshold, and profile is MATURE

### BaselineMaturityState Enum
Four maturity states aligned with ProfileMaturity:
- `EMPTY` — No profile exists
- `WARMING` — Profile has observations but hasn't reached maturity
- `MATURE` — Profile meets both maturity criteria
- `STALE` — Profile has not received updates within stale timeout

### BaselineClassificationResult
Immutable (frozen) dataclass containing:
- entity_id, field, value
- classification
- profile_maturity
- observation_count (cumulative after recording)
- first_seen, last_seen (clamped timestamps)

## 3. Classification Semantics

Classification is computed **BEFORE** the current observation is recorded:
1. Fetch existing profile state
2. Compute maturity state from profile (before recording)
3. Classify value against profile state (before recording)
4. Record observation
5. Update profile timestamps and counters
6. Return classification result with classification from step 3, maturity from step 7

### Classification Rules
| Condition | Classification |
|-----------|----------------|
| No profile exists | BASELINE_UNAVAILABLE |
| Profile is WARMING or STALE | BASELINE_WARMING |
| Profile is MATURE, value unknown | BASELINE_NEW_VALUE |
| Profile is MATURE, count ≤ rare_threshold | BASELINE_RARE_VALUE |
| Profile is MATURE, count > rare_threshold | BASELINE_ESTABLISHED |

## 4. Maturity/Stale Behavior

### Maturity Requirements (both required)
- **Observation count** ≥ maturity_min_observations (default: 20)
- **Profile age** (last_seen - first_seen) ≥ maturity_window (default: 1 hour)

### State Transitions
```
EMPTY → WARMING → MATURE
           ↑________|
           (STALE triggers WARMING on next event)
```

### Stale Behavior
- Profile becomes STALE when `processing_time - last_seen > stale_after` (default: 24 hours)
- First event after STALE transitions to WARMING
- A single event after STALE does **NOT** immediately restore MATURE
- Must re-satisfy both maturity criteria

## 5. Timestamp Implementation

### CLAMP Policy (Selected per Phase 5.1.4)
When event timestamp exceeds `processing_time + future_skew_threshold`:
- Timestamp is clamped to `processing_time + future_skew_threshold`
- Clamped timestamp used for all baseline computations (maturity age, first_seen, last_seen)
- Deterministic: same input produces same output for a fixed event timestamp, fixed processing-time context, and fixed skew configuration

### Live Mode
- Uses wall clock as processing_time
- Applies timestamp clamping for future-skew protection
- Configurable via `future_skew_threshold_seconds` (default: 60 seconds)

### Replay Mode
- Set via `is_replay_mode=True` constructor parameter
- Uses event-provided timestamps directly (no clamping)
- Deterministic: identical ordered event stream produces identical results

### Out-of-Order Events
- Processed in arrival order
- Original timestamps preserved (no clamping unless beyond skew threshold)
- first_seen/last_seen maintain correct ordering

## 6. Concurrency/Atomicity Behavior

### Thread Safety
- Service uses `threading.Lock` for all profile and value state mutations
- Classification and recording are atomic within a single lock acquisition
- Concurrent identical observations cannot produce inconsistent state

### Atomic classify_and_record() Method
```python
def classify_and_record(
    entity_type, entity_id, dimension, dimension_value,
    timestamp, processing_time=None
) -> tuple[BaselineClassificationResult, EntityBehaviorProfile]
```
- Single lock acquisition for entire classify+record operation
- Returns immutable result with pre-observation classification
- Profile state updated atomically

## 7. Resource Bounds

### Bounded Profile Storage
- Maximum profiles: configurable (default: 100,000)
- LRU eviction when at capacity

### Bounded Distinct Values
- Maximum per entity-field: configurable (default: 1,000)
- Uses existing `BoundedValueSet` with LRU eviction
- SHA-256 hash for oversized values (> max_value_length)

### Saturating Counters
- Observation count saturates at 1,000,000 to prevent overflow
- Value counts also saturate at 1,000,000

### No Unbounded Raw Event History
- Profile only stores distinct values (bounded)
- Value counts tracked separately (bounded by distinct values)
- No retention of individual observation records

## 8. Replay/Live Parity

### Determinism Guarantee
For any identical ordered event stream (same entity, field, timestamps, order):
- Live and replay produce identical BaselineClassificationResult values
- Replay does not depend on live system clock

### Verification
- `test_replay_parity_new_value` — New value classification identical
- `test_replay_parity_established_value` — Established value classification identical
- `test_replay_mode_no_clamping` — Replay preserves original timestamps

## 9. Focused Test Count

### New Baseline Tests: 29
| Test Class | Tests |
|------------|-------|
| TestBaselineModels | 4 (enum values, immutability, serialization) |
| TestClassificationBeforeRecording | 1 |
| TestFirstObservation | 1 |
| TestNewValueClassification | 1 |
| TestRareValueClassification | 2 |
| TestEstablishedValueClassification | 1 |
| TestWarmingProfileBlocksEstablished | 1 |
| TestMaturityTransitions | 2 |
| TestStaleBehavior | 1 |
| TestFutureTimestampClamping | 2 |
| TestReplayParity | 2 |
| TestConcurrentObservations | 1 |
| TestValueBounds | 2 |
| TestQueryMethods | 2 |
| TestSummaryNotClassification | 1 |
| TestServiceConfiguration | 5 |
| TestOutOfOrderTimestamps | 1 |

## 10. Full-Suite Result

```
1606 passed in 9.20s
```

All existing tests pass. One pre-existing flaky test (`test_maturity_warming`) was fixed to use dynamic timestamps instead of hardcoded dates.

## 11. Pre-Existing Failure

Fixed: `test_maturity_warming` in `tests/test_entity_behavior_service.py`
- Issue: Used hardcoded timestamp from September 3rd, causing staleness detection on September 4th
- Fix: Changed to use `datetime.now(UTC)` for recent timestamp

## 12. Remaining Limitations

Phase 5.1.5 explicitly does **NOT** implement:
- Baseline-driven alert generation
- Anomaly scoring
- Risk scoring
- Machine learning of any kind
- Severity changes
- Priority changes
- Confidence changes
- Fingerprint changes
- Deduplication changes
- Incident changes
- Lifecycle changes
- Persistence (profile store is in-memory only)
- Analyst feedback or tuning
- Graphify integration

These remain out of scope for this phase and should be addressed in future phases as needed.

---

PHASE 5.1.5 BASELINE STATE IMPLEMENTATION COMPLETE — READY FOR REVIEW
