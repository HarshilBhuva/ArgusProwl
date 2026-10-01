# Phase 5.0.4 Research Report: Explainable Rare-Value Detection

**Date:** 2026-09-03
**Phase:** 5.0.4 — Architecture Research
**Status:** COMPLETE — Awaiting Implementation

---

## Executive Summary

Phase 5.0.4 designs bounded, explainable rare-value detection as an extension to the existing EntityBehavior first-seen capability (Phase 5.0.2). The design leverages the existing `EntityBehaviorService`, `BoundedValueSet`, and `EntityBehaviorProfile` infrastructure, adding only the minimal state required for frequency-based rarity detection.

**Key Design Decisions:**
- **Rare definition**: Value observed fewer than N times total (configurable threshold)
- **State model**: Bounded per-value counters added to `EntityBehaviorService`
- **Maturity requirement**: Profile must have at least `min_observations` total events
- **Eviction handling**: Explicit contract that evicted values lose count history
- **Alert bounding**: Maximum detections per entity per window prevents flooding

---

## 1. Current Implementation Audit

### 1.1 Existing Components

| Component | Location | Current Capability |
|-----------|----------|-------------------|
| `EntityBehaviorProfile` | `app/behavior/entity_behavior_profile.py` | Tracks first_seen, last_seen, observation_count, maturity (EMPTY/WARMING/MATURE/STALE) |
| `BoundedValueSet` | `app/behavior/bounded_value_set.py` | Stores distinct values with LRU eviction; SHA-256 for oversized values; O(1) membership |
| `EntityBehaviorService` | `app/behavior/entity_behavior_service.py` | Manages profiles + value sets; thread-safe; LRU eviction at profile and value levels |
| `EntityBehaviorDetector` | `app/behavior/entity_behavior_detector.py` | Detects first-seen values; emits `DetectionResult` with evidence |
| `DetectionResult` | `app/models/detection_result.py` | Structured evidence: field/observed/condition; confidence; explanation |
| `DetectionManager` | `app/detection/detection_manager.py` | Orchestrates detectors; calls `observe()` then `detect()` |
| `RuleLoader` | `app/detection/rule_loader.py` | Loads YAML rules; validates parameters; constructs detectors |
| `ContextualIntelligenceService` | `app/intelligence/service.py` | Provides contextual assessments for detections |
| `DecisionEngine` | `app/decision_engine/decision_engine.py` | Processes `DetectionResult` into `Alert`; deduplication; correlation |
| `ReplayEngine` | `app/replay/replay_engine.py` | Replays logs through production pipeline; isolated state per run |

### 1.2 Current First-Seen State

**What exists:**
- `BoundedValueSet` tracks distinct values per profile via membership (set semantics)
- `EntityBehaviorProfile.observation_count` tracks total events for the profile
- `EntityBehaviorProfile.maturity` tracks WARMING/MATURE/STALE state
- `check_and_record_first_seen()` atomically checks membership and records

**What does NOT exist:**
- Per-value observation counts (only set membership)
- Frequency-based rarity detection
- Configurable rarity threshold
- Minimum observation threshold for rare detection
- Alert rate limiting per entity

### 1.3 Reusability Assessment

| Component | Reusable? | Notes |
|-----------|-----------|-------|
| `EntityBehaviorService` | Yes (extend) | Add per-value counter map alongside value set |
| `BoundedValueSet` | Yes (extend) | Add optional counter tracking |
| `EntityBehaviorProfile` | Yes (extend) | Add `distinct_value_count` field |
| `EntityBehaviorDetector` | Yes (extend) | Add rare detection logic alongside first-seen |
| `DetectionResult` | Yes (reuse) | Extend evidence with frequency fields |
| `RuleLoader` | Yes (extend) | Add `rare_threshold` parameter validation |
| `ReplayEngine` | Yes (reuse) | Same event sequence = same results |

---

## 2. Definition of "Rare"

### 2.1 Chosen Definition

**A value is "rare" if it has been observed fewer than N times total for the entity+dimension profile, where N is the configured `rare_threshold`.**

Formally:
```
is_rare(value, profile) = profile.value_counts.get(value, 0) < rare_threshold
```

### 2.2 Why This Definition

| Criterion | Satisfied? | Explanation |
|-----------|------------|-------------|
| Deterministic | Yes | Same event sequence → same counts → same rarity decision |
| Explainable | Yes | Evidence includes exact count, threshold, and total observations |
| Event/replay compatible | Yes | Counts driven by event order, not wall-clock |
| Bounded | Yes | Counters are integers; bounded by max_values_per_profile |
| Edge-case resistant | Yes | Division-by-zero impossible; empty profile handled |

### 2.3 Alternative Definitions Considered

| Definition | Rejected Because |
|------------|------------------|
| Value observed by fewer than N distinct entities | Requires cross-entity state; out of scope |
| Value observed in fewer than N% of events | Requires percentage calculation; floating point; edge case on empty |
| Value observed once but profile mature | Too specific; doesn't generalize |
| Sliding window frequency | Requires timestamp-based windowing; more complex; replay harder |
| Deviation from mean frequency | Requires statistical computation; out of scope |

### 2.4 Event That Triggers Rare Detection

An event triggers rare-value detection when:
1. The entity+dimension profile exists (or is created)
2. The dimension value has been observed fewer than `rare_threshold` times total
3. The profile meets maturity requirements (see Section 5)

---

## 3. Historical State Requirements

### 3.1 Current Profile Model Analysis

The current `EntityBehaviorProfile` stores:
- `observation_count`: Total events for this profile
- `first_seen`, `last_seen`: Timestamps
- `maturity`: WARMING/MATURE/STALE

**Missing for rare detection:**
- Per-value observation counts

### 3.2 Required State Addition

Add a bounded per-value counter map to `EntityBehaviorService`:

```python
# profile_key -> {value: count}
self._value_counts: dict[str, dict[str, int]] = {}
```

This is bounded because:
- One entry per profile (max `max_profiles`)
- One count per distinct value (max `max_values_per_profile`)
- Counts are integers (4-8 bytes each)

### 3.3 LRU Eviction Impact Analysis

**Critical Finding:** LRU eviction of values means historical frequency semantics are **lossy**.

When a value is evicted from `BoundedValueSet`:
- Its membership is lost (can be re-detected as first-seen)
- Its count is lost (can be re-detected as rare)

**Design Contract:**
> Evicted values lose all historical context. If a value is evicted and re-observed, it is treated as a new observation with count=1. This is an acceptable trade-off for bounded memory.

**Mitigation:** The `rare_threshold` should be set low enough (e.g., 3-5) that evicted values are unlikely to be legitimately rare in production, but high enough to catch genuinely unusual values.

### 3.4 Profile Eviction Impact

When a profile is evicted:
- All per-value counts for that profile are lost
- All first-seen and rare detection state is lost
- Re-observation triggers fresh detection

This is consistent with the existing first-seen semantics.

---

## 4. Profile Semantics

### 4.1 Fields in EntityBehaviorProfile

| Field | Current | New | Purpose |
|-------|---------|-----|---------|
| `observation_count` | Yes | — | Total events for profile |
| `distinct_value_count` | No | Yes | Number of distinct values currently tracked |
| `first_seen` | Yes | — | Earliest observation timestamp |
| `last_seen` | Yes | — | Latest observation timestamp |
| `maturity` | Yes | — | WARMING/MATURE/STALE |

### 4.2 Fields in EntityBehaviorService (Internal)

| Field | Purpose |
|-------|---------|
| `_value_counts: dict[str, dict[str, int]]` | Per-profile, per-value observation counts |

### 4.3 Semantics Clarification

**Total observation count (`observation_count`):**
- Increments on every event for the profile
- Not affected by eviction

**Per-value observation count (`_value_counts[profile_key][value]`):**
- Increments on every event with that value
- Reset to 0 when value is evicted
- Never exceeds `rare_threshold` in evidence (capped for display)

**Distinct-value count (`distinct_value_count`):**
- Increments when a new value is added to `BoundedValueSet`
- Decrements when a value is evicted from `BoundedValueSet`
- Reflects current tracked distinct values, not historical

**First seen / Last seen:**
- Unchanged from current semantics

**Maturity:**
- Unchanged from current semantics (based on `observation_count` and `stale_timeout`)

**Value eviction:**
- When `BoundedValueSet` evicts a value via LRU, the corresponding count is removed
- Evicted value can be re-detected as both first-seen AND rare

**Profile eviction:**
- When service evicts a profile via LRU, all value counts for that profile are removed
- Consistent with existing first-seen behavior

---

## 5. Maturity Requirements

### 5.1 Chosen Maturity Contract

Rare detection requires the profile to be in **WARMING** or **MATURE** state with at least `min_observations` total events.

```
is_mature_for_rare(profile) = profile.observation_count >= min_observations
```

### 5.2 Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `min_observations` | 3 | Minimum total observations before rare detection activates |
| `rare_threshold` | 3 | Value count below which detection triggers |

### 5.3 Behavior by Maturity State

| State | Rare Detection? | Explanation |
|-------|-----------------|-------------|
| EMPTY | No | No observations yet |
| WARMING (count < min_observations) | No | Profile not yet mature enough |
| WARMING (count >= min_observations) | Yes | Profile has enough history |
| MATURE | Yes | Profile is fully mature |
| STALE | Yes | Stale profiles still participate (consistent with first-seen) |

### 5.4 Profile Reactivation

When a stale profile receives a new observation:
- Profile transitions back to WARMING or MATURE (based on count)
- Rare detection continues normally
- Consistent with existing first-seen semantics

---

## 6. Configuration Contract

### 6.1 YAML Schema Extension

Add optional parameters to `EntityBehaviorDetector` rules:

```yaml
rule_id: rare_process_detection
detector: EntityBehaviorDetector
enabled: true
version: 1
confidence_threshold: 0.8
tactic: Discovery
technique: T1057

parameters:
  entity:
    type: hostname
  dimension:
    field: process_name
  rare:
    threshold: 3        # Value observed fewer than 3 times = rare
    min_observations: 5 # Profile must have 5+ total observations
```

### 6.2 Validation Rules

| Parameter | Type | Validation |
|-----------|------|------------|
| `rare.threshold` | int | Must be positive (> 0) |
| `rare.min_observations` | int | Must be positive (> 0) |
| `rare.min_observations` | int | Must be >= `rare.threshold` (otherwise all values are rare) |

### 6.3 Rejected Configurations

| Configuration | Reason for Rejection |
|---------------|----------------------|
| `threshold: 0` | Division-by-zero risk; meaningless |
| `threshold: -1` | Negative threshold; nonsensical |
| `min_observations: 0` | No maturity requirement; trivial |
| `min_observations < threshold` | All values would be rare by definition |
| Missing `rare` section | Fall back to first-seen only (backward compatible) |

### 6.4 RuleLoader Integration

Extend `_parse_behavior_params()` to validate rare parameters:

```python
# Parse rare configuration (optional)
rare_config = parameters.get("rare", {})
if rare_config:
    if not isinstance(rare_config, dict):
        raise DetectionError("rare must be a mapping.")
    
    threshold = rare_config.get("threshold")
    if not isinstance(threshold, int) or threshold <= 0:
        raise DetectionError("rare.threshold must be a positive integer.")
    
    min_obs = rare_config.get("min_observations", threshold)
    if not isinstance(min_obs, int) or min_obs <= 0:
        raise DetectionError("rare.min_observations must be a positive integer.")
    
    if min_obs < threshold:
        raise DetectionError(
            "rare.min_observations must be >= rare.threshold."
        )
    
    params["rare_threshold"] = threshold
    params["rare_min_observations"] = min_obs
```

---

## 7. DetectionResult Contract

### 7.1 Evidence Fields

Reuse existing `DetectionResult`. Add evidence fields for rare detection:

```python
evidence = [
    {"field": "entity_type", "observed": "hostname", "condition": "equals"},
    {"field": "entity_id", "observed": "workstation01", "condition": "equals"},
    {"field": "dimension", "observed": "process_name", "condition": "equals"},
    {"field": "observed_value", "observed": "suspicious_tool.exe", "condition": "equals"},
    {"field": "observation_count", "observed": 2, "condition": "less_than"},
    {"field": "rarity_threshold", "observed": 3, "condition": "equals"},
    {"field": "total_profile_observations", "observed": 15, "condition": "equals"},
    {"field": "profile_maturity", "observed": "mature", "condition": "equals"},
]
```

### 7.2 Metadata Fields

```python
metadata = {
    "entity_type": "hostname",
    "entity_id": "workstation01",
    "dimension": "process_name",
    "observed_value": "suspicious_tool.exe",
    "observation_count": 2,
    "rarity_threshold": 3,
    "total_observations": 15,
    "profile_maturity": "mature",
    "is_first_seen": False,  # Distinguish from first-seen detection
}
```

### 7.3 Explanation Format

> The process `suspicious_tool.exe` observed 2 times for hostname `workstation01` is rare (threshold: 3). Total profile observations: 15. Profile maturity: mature.

### 7.4 No Generic Scoring

Do NOT add a generic "behavioral risk score" or "anomaly score". The detection is binary: rare or not rare. Confidence comes from the configured `confidence_threshold`.

---

## 8. Replay Semantics

### 8.1 Determinism Guarantee

The same event sequence must produce the same rare-value results.

**Mechanism:**
- Counts are driven by event order, not wall-clock time
- `BoundedValueSet` LRU eviction is deterministic (same insertion order → same eviction order)
- Profile creation is deterministic (same entity+dimension → same profile key)

### 8.2 Event Timestamps

Event timestamps drive `first_seen`/`last_seen`/`maturity` calculations but NOT rarity decisions. Rarity is purely count-based.

### 8.3 Fresh State Per Replay

Each replay run creates fresh `EntityBehaviorService` and `BoundedValueSet` instances. No state leaks between replays.

### 8.4 Replay Verification

```python
def test_replay_parity():
    events = [...]  # Same sequence
    
    # Live run
    service1 = EntityBehaviorService()
    detector1 = EntityBehaviorDetector(..., behavior_service=service1)
    results1 = [detector1.detect(e) for e in events]
    
    # Replay run
    service2 = EntityBehaviorService()
    detector2 = EntityBehaviorDetector(..., behavior_service=service2)
    results2 = [detector2.detect(e) for e in events]
    
    # Same matches
    assert [r.matched for r in results1] == [r.matched for r in results2]
```

---

## 9. Security Analysis

### 9.1 Threat Matrix

| Threat | Risk | Mitigation |
|--------|------|------------|
| **Baseline poisoning** | Medium | Attacker generates many rare values to establish "normal" |
| **Value churn** | Low | LRU eviction limits tracked values; evicted values reset |
| **Entity explosion** | Low | `max_profiles` bounds entity count; LRU eviction |
| **Profile churn** | Low | Same as entity explosion |
| **Counter overflow** | None | Python integers are arbitrary precision; bounded by max_values |
| **Oversized values** | Low | SHA-256 hash representation (existing) |
| **State exhaustion** | Low | Bounded by `max_profiles` and `max_values_per_profile` |
| **Alert flooding** | **High** | Attacker generates many rare values rapidly |
| **Eviction-induced false rarity** | Medium | Evicted values re-detected as rare |
| **Stale-profile behavior** | Low | Consistent with first-seen; stale profiles still detect |
| **Replay divergence** | None | Deterministic; same input → same output |

### 9.2 Alert Flooding Analysis

**Attack Scenario:**
An attacker generates 1000 unique process names on a single host within a short window. With `rare_threshold=3`, each new process name triggers a rare detection until the count reaches 3.

**Mitigation:**
1. **Bounded output**: Maximum `rare_threshold` detections per value (once count >= threshold, no more rare alerts)
2. **Rate limiting**: Optional per-entity detection rate limit (future phase)
3. **Confidence tuning**: Lower confidence for rare detections (e.g., 0.5 instead of 1.0)
4. **Deduplication**: Existing `DecisionEngine` deduplication applies

**Current Limitation:**
No per-entity rate limiting exists in current architecture. This is a known limitation.

### 9.3 Eviction-Induced False Rarity

**Scenario:**
1. Value A observed 100 times (not rare)
2. Value A evicted due to LRU (new value B added)
3. Value A observed again → detected as rare (count=1)

**Assessment:**
This is an inherent limitation of bounded state. The trade-off is acceptable because:
- Eviction only occurs under memory pressure
- Production `max_values_per_profile=1000` makes eviction rare for normal workloads
- The alternative (unbounded state) is worse for scalability

**Documentation Requirement:**
Explicitly document this limitation in the rule documentation.

---

## 10. Alternatives Comparison

| Alternative | Pros | Cons | Verdict |
|-------------|------|------|---------|
| **1. Cumulative bounded per-value counts** (CHOSEN) | Simple; deterministic; replay-compatible; bounded memory | Lossy on eviction | **SELECTED** |
| **2. Sliding-window per-value counts** | Time-bounded; ignores old observations | Requires timestamp tracking; more complex; replay harder | Rejected |
| **3. Approximate frequency structures** (Count-Min Sketch) | Memory efficient; no eviction loss | Probabilistic; not deterministic; replay divergence | Rejected |
| **4. No rare detection until persistent storage** | Simplest; no state loss | No rare detection in Phase 5; defers value | Rejected |

### 10.1 Why Cumulative Bounded Counts

1. **Deterministic**: Same events → same counts → same detections
2. **Bounded**: Memory bounded by `max_profiles * max_values_per_profile`
3. **Explainable**: Exact counts in evidence
4. **Replay-compatible**: No wall-clock dependency
5. **Simple**: Minimal code changes to existing service
6. **Consistent**: Same semantics as first-seen detection

---

## 11. Implementation Boundary

### 11.1 IN Scope (Phase 5.0.5 Implementation)

**Core Changes:**
1. `EntityBehaviorService`:
   - Add `_value_counts: dict[str, dict[str, int]]`
   - Update `check_and_record_first_seen()` to track counts
   - Add `get_value_count()` method
   - Update eviction to clear counts

2. `EntityBehaviorProfile`:
   - Add `distinct_value_count` field
   - Update `to_dict()` / `from_dict()`

3. `EntityBehaviorDetector`:
   - Add `rare_threshold` and `rare_min_observations` parameters
   - Add `_is_rare()` method
   - Update `detect()` to check rarity
   - Update `_build_first_seen_result()` to handle rare detections

4. `RuleLoader`:
   - Extend `_parse_behavior_params()` for rare configuration
   - Validate rare parameters

5. Tests:
   - All tests from Section 12

**Configuration:**
- Optional `rare:` section in YAML rules
- Backward compatible (missing = first-seen only)

### 11.2 OUT of Scope

| Item | Reason |
|------|--------|
| ML / statistical anomaly detection | Out of scope per architecture guardrails |
| Adaptive baselines | Requires learning; out of scope |
| Behavioral risk scores | Generic scoring rejected per design |
| Persistent storage | Out of scope; in-memory only |
| Distributed state | Single-node only |
| Graph relationships | Cross-entity analysis out of scope |
| Cross-entity learning | Isolated profiles only |
| Automatic threshold tuning | Manual configuration only |
| Per-entity rate limiting | Known limitation; future phase |
| Sliding window counts | More complex; not needed |

---

## 12. Test Plan

### 12.1 Test Categories

| Category | Test Count | Description |
|----------|------------|-------------|
| Immature profile | 3 | Profile below min_observations |
| Mature profile | 3 | Profile above min_observations |
| Common value | 2 | Value above threshold → no detection |
| Rare value | 3 | Value below threshold → detection |
| Threshold boundary | 3 | Exactly at threshold |
| Repeated observations | 2 | Count increments correctly |
| Multiple values | 2 | Different values tracked independently |
| Value eviction | 2 | Evicted value resets count |
| Profile eviction | 2 | Evicted profile resets all counts |
| Stale profile | 2 | Stale profiles still detect rare |
| Out-of-order events | 2 | Counts correct regardless of order |
| Equal timestamps | 2 | Deterministic with equal timestamps |
| Replay parity | 2 | Same sequence → same results |
| Concurrent updates | 3 | Thread-safe count updates |
| Configuration validation | 5 | Invalid configs rejected |
| Alert flooding / bounded output | 2 | Detection stops after threshold |

**Total: ~41 tests**

### 12.2 Test Details

#### Immature Profile Tests
```python
def test_rare_detection_disabled_below_min_observations():
    """Profile with count < min_observations does not detect rare values."""
    service = EntityBehaviorService()
    detector = make_detector(name="rare_test", behavior_service=service, 
                             rare_threshold=3, rare_min_observations=5)
    # Add 2 events (below min_observations=5)
    for i in range(2):
        event = make_event(hostname="host", process_name=f"proc_{i}")
        result = detector.detect(event)
        assert not result.matched  # Profile not mature enough
```

#### Mature Profile Tests
```python
def test_rare_detection_enabled_above_min_observations():
    """Profile with count >= min_observations detects rare values."""
    service = EntityBehaviorService()
    detector = make_detector(name="rare_test", behavior_service=service,
                             rare_threshold=3, rare_min_observations=3)
    # Add 3 events (at min_observations)
    for i in range(3):
        event = make_event(hostname="host", process_name=f"proc_{i}")
        detector.detect(event)
    # Now detect rare value
    event = make_event(hostname="host", process_name="rare_proc")
    result = detector.detect(event)
    assert result.matched  # rare_proc observed 1 time < threshold 3
```

#### Common Value Tests
```python
def test_common_value_no_detection():
    """Value observed >= threshold times does not trigger rare detection."""
    service = EntityBehaviorService()
    detector = make_detector(name="rare_test", behavior_service=service,
                             rare_threshold=3, rare_min_observations=1)
    # Observe value 3 times (at threshold)
    for i in range(3):
        event = make_event(hostname="host", process_name="common_proc")
        detector.detect(event)
    # Fourth observation should not be rare
    event = make_event(hostname="host", process_name="common_proc")
    result = detector.detect(event)
    assert not result.matched  # count=4 >= threshold=3
```

#### Rare Value Tests
```python
def test_rare_value_detection():
    """Value observed < threshold times triggers rare detection."""
    service = EntityBehaviorService()
    detector = make_detector(name="rare_test", behavior_service=service,
                             rare_threshold=3, rare_min_observations=1)
    # Observe value 2 times
    for i in range(2):
        event = make_event(hostname="host", process_name="rare_proc")
        detector.detect(event)
    # Third observation should still be rare (count=2 < threshold=3)
    event = make_event(hostname="host", process_name="rare_proc")
    result = detector.detect(event)
    assert result.matched
    assert result.evidence[0]["field"] == "observation_count"
    assert result.evidence[0]["observed"] == 2
```

#### Threshold Boundary Tests
```python
def test_at_threshold_no_detection():
    """Value at exactly threshold does not trigger detection."""
    # ... (see common value test)

def test_below_threshold_detection():
    """Value one below threshold triggers detection."""
    # ... (see rare value test)

def test_one_above_threshold_no_detection():
    """Value one above threshold does not trigger detection."""
    service = EntityBehaviorService()
    detector = make_detector(name="rare_test", behavior_service=service,
                             rare_threshold=3, rare_min_observations=1)
    for i in range(4):
        event = make_event(hostname="host", process_name="proc")
        detector.detect(event)
    event = make_event(hostname="host", process_name="proc")
    result = detector.detect(event)
    assert not result.matched  # count=4 > threshold=3
```

#### Value Eviction Tests
```python
def test_evicted_value_resets_count():
    """Evicted value loses count and can be re-detected as rare."""
    service = EntityBehaviorService(max_values_per_profile=3)
    detector = make_detector(name="rare_test", behavior_service=service,
                             rare_threshold=3, rare_min_observations=1)
    # Add 3 values to fill the buffer
    for i in range(3):
        event = make_event(hostname="host", process_name=f"proc_{i}")
        detector.detect(event)
    # Add 4th value → evicts proc_0
    event = make_event(hostname="host", process_name="proc_3")
    detector.detect(event)
    # proc_0 was observed once, evicted, now observed again
    event = make_event(hostname="host", process_name="proc_0")
    result = detector.detect(event)
    assert result.matched  # count reset to 1 after eviction
```

#### Configuration Validation Tests
```python
def test_zero_threshold_rejected(tmp_path):
    rule_data = {
        "rule_id": "bad_rule",
        "detector": "EntityBehaviorDetector",
        "parameters": {
            "entity": {"type": "hostname"},
            "dimension": {"field": "process_name"},
            "rare": {"threshold": 0, "min_observations": 1},
        },
    }
    # ... write rule, load, expect DetectionError

def test_negative_threshold_rejected(tmp_path):
    # threshold: -1 → DetectionError

def test_min_observations_less_than_threshold_rejected(tmp_path):
    # min_observations: 2, threshold: 5 → DetectionError
```

---

## 13. Implementation Scope Summary

### 13.1 Files to Modify

| File | Change |
|------|--------|
| `app/behavior/entity_behavior_service.py` | Add `_value_counts`; update `check_and_record_first_seen()` |
| `app/behavior/entity_behavior_profile.py` | Add `distinct_value_count` field |
| `app/behavior/entity_behavior_detector.py` | Add rare detection logic |
| `app/detection/rule_loader.py` | Extend `_parse_behavior_params()` |
| `tests/test_entity_behavior_service.py` | Add count tracking tests |
| `tests/test_entity_behavior_detector.py` | Add rare detection tests |
| `tests/test_entity_behavior_rule_loader.py` | Add rare config validation tests |
| `tests/test_entity_behavior_hardening.py` | Add concurrency/eviction tests |

### 13.2 Files to Create

None. All changes are additive to existing files.

### 13.3 Backward Compatibility

- Missing `rare:` section → first-seen only (existing behavior)
- Existing tests continue to pass
- New tests added alongside existing

---

## 14. Rejected Alternatives Summary

| Alternative | Reason Rejected |
|-------------|-----------------|
| Sliding window counts | Requires timestamp-based windowing; more complex; replay harder |
| Count-Min Sketch | Probabilistic; not deterministic; replay divergence |
| Persistent storage | Out of scope; in-memory only for Phase 5 |
| Cross-entity analysis | Isolated profiles only; out of scope |
| Adaptive thresholds | Requires learning; out of scope |
| Generic risk scores | Rejected per design; binary rare/not-rare only |

---

## 15. Known Limitations

1. **Eviction-induced false rarity**: Evicted values lose count history and can be re-detected as rare. Documented trade-off for bounded memory.

2. **No per-entity rate limiting**: Attacker can generate many rare values to flood alerts. Mitigated by bounded state and deduplication; rate limiting is future work.

3. **No time-bounded counts**: Counts are cumulative, not windowed. Old observations count toward rarity forever (until eviction).

4. **Single-node only**: No distributed state; each instance has independent profiles.

---

## 16. Next Steps

1. **Review**: This report for architecture approval
2. **Implement**: Phase 5.0.5 implementation per this design
3. **Test**: Execute all tests from Section 12
4. **Validate**: Run full test suite (`pytest -q`)
5. **Document**: Update `CURRENT_STATE.md` with Phase 5.0.4 completion

---

PHASE 5.0.4 ARCHITECTURE COMPLETE — READY FOR REVIEW

## Related Documents

- [[Architecture]]
- [[CURRENT_STATE]]
- [[ARCHITECTURE_GUARDRAILS]]
