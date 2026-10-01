# PHASE 4.8.4 REPORT — RESEARCH: REPLAY INTEGRATION / EVALUATION ISOLATION

**Status**: Research Complete  
**Date**: 2026-09-02  
**Scope**: Research-only — no implementation changes

---

## 1. Current Replay Architecture

### 1.1 Execution Flow

```
ReplayReader.read_events()
  → NormalizedEvent (from Zeek conn.log)
  → ReplayEngine._process_replay_event()
      ├── TemporalEngine.observe(event)  [if provided]
      ├── FeatureExtractor.extract(event)
      ├── DetectionManager.process_feature_vector(feature_vector)
      └── BeaconingDetector.detect(event)  [if provided]
  → list[DetectionResult]
  → ReplayEngine._decide_alerts()
      ├── ContextualIntelligenceService.evaluate(result, event)  [if provided]
      └── DecisionEngine.process_detection_result(result, assessment)  [if provided]
  → list[Alert] (returned by run())
```

### 1.2 Key Implementation Details

**File**: `app/replay/replay_engine.py`

```python
class ReplayEngine:
    def __init__(
        self,
        log_path: str | Path,
        feature_extractor: FeatureExtractor | None = None,
        detection_manager: DetectionManager | None = None,
        temporal_engine: TemporalEngine | None = None,
        beaconing_detector: BeaconingDetector | None = None,
        intelligence_service: ContextualIntelligenceService | None = None,
        decision_engine: DecisionEngine | None = None,
    ) -> None:
        self._reader = ReplayReader(log_path)
        self._feature_extractor = feature_extractor or FeatureExtractor()
        self._detection_manager = detection_manager or RuleLoader().build_detection_manager()
        self._temporal_engine = temporal_engine
        self._beaconing_detector = beaconing_detector
        self._intelligence_service = intelligence_service
        self._decision_engine = decision_engine
```

**Critical observation**: `ReplayEngine` accepts `DecisionEngine` via constructor injection. When `decision_engine` is `None`, `_decide_alerts()` falls back to counting detections without creating `Alert` objects:

```python
if self._intelligence_service is None or self._decision_engine is None:
    self._alerts_generated += 1
    continue
```

### 1.3 What Replay Currently Uses

| Component | Used? | Notes |
|-----------|-------|-------|
| `ReplayReader` | Yes | Parses Zeek logs |
| `FeatureExtractor` | Yes | Extracts features from events |
| `DetectionManager` | Yes | Runs detectors |
| `TemporalEngine` | Optional | For beaconing detection |
| `BeaconingDetector` | Optional | Per-event beaconing check |
| `ContextualIntelligenceService` | Optional | For contextual assessment |
| `DecisionEngine` | Optional | For alert synthesis |
| `AlertManager` | **No** | Not used |
| `AlertQueue` | **No** | Not used |
| `IncidentService` | **No** | Not used |
| `EntityCorrelationService` | **No** | Not used |
| Providers | **No** | Not used |

### 1.4 What Replay Currently Creates

- **Alerts**: Yes, but only when both `intelligence_service` AND `decision_engine` are provided
- **Incidents**: No — `IncidentService` is not injected into `ReplayEngine`
- **Queue entries**: No — `AlertQueue` is not used

---

## 2. Current State Sharing

### 2.1 What is Shared Between Replay and Live

**Currently shared (by design)**:
- `DetectionManager` — can be passed in or created fresh
- `FeatureExtractor` — can be passed in or created fresh
- `TemporalEngine` — can be passed in or created fresh
- `ContextualIntelligenceService` — can be passed in or created fresh
- `DecisionEngine` — can be passed in or created fresh

**Currently NOT shared**:
- `AlertManager` — replay does not use it
- `AlertQueue` — replay does not use it
- `IncidentService` — replay does not use it
- `EntityCorrelationService` — replay does not use it
- Providers — replay does not dispatch to them

### 2.2 Application Container

**File**: `app/core/application.py`

The `Application` class registers services as singletons in a `ServiceContainer`:

```python
self._container.register_singleton(
    DecisionEngine,
    lambda: DecisionEngine(
        incident_service=self._container.resolve(IncidentService),
        entity_correlation_service=self._container.resolve(EntityCorrelationService),
    ),
)
```

**Key finding**: The live `DecisionEngine` is constructed with `IncidentService` and `EntityCorrelationService`. However, `ReplayEngine` constructs its **own** `DecisionEngine` instance when one is not provided:

```python
self._decision_engine = decision_engine  # None by default
```

When `decision_engine=None`, replay falls back to counting detections without creating alerts.

### 2.3 Isolation Status

**Current state**: Replay is **already isolated** from:
- `AlertQueue` (verified by `test_replay_does_not_mutate_live_queue`)
- `AlertManager`
- Providers
- Live `DecisionEngine` singleton

**Gap**: Replay does **not** use `IncidentService` or `EntityCorrelationService`, so:
- No incidents are created during replay
- No entity correlation occurs during replay
- `Alert.incident_id` is always `None` for replay-generated alerts

---

## 3. Incident Correlation Behavior

### 3.1 Current Behavior

When `ReplayEngine` is constructed **without** `DecisionEngine` (default):
- `_decide_alerts()` counts detections but does not create `Alert` objects
- No `IncidentService` is involved
- No `EntityCorrelationService` is involved

When `ReplayEngine` is constructed **with** a `DecisionEngine` that has `IncidentService`:
- Alerts are created with `incident_id` set (via `_associate_with_incident()`)
- The same `IncidentService` instance is shared with live processing
- **This is a state leakage risk**

### 3.2 Should Replay Generate `Alert.incident_id`?

**Analysis**:

1. **Semantic parity argument**: If live processing generates incidents for alerts with entity context, replay should do the same to produce equivalent results.

2. **Isolation argument**: Replay should use an **isolated** `IncidentService` so that:
   - Live incidents are not polluted by replay data
   - Multiple replay runs do not share incident state
   - Replay results are deterministic and repeatable

3. **Current code supports this**: `DecisionEngine` already accepts optional `IncidentService` and `EntityCorrelationService` via constructor injection. `ReplayEngine` already accepts optional `DecisionEngine`.

### 3.3 Recommended Behavior

Replay **should** generate `Alert.incident_id` when:
- The `DecisionEngine` is provided with an isolated `IncidentService`
- The `DecisionEngine` is provided with an isolated `EntityCorrelationService`
- Alerts have entity context

This provides:
- Semantic parity with live processing
- Complete isolation from live state
- Deterministic, repeatable results

---

## 4. Determinism Analysis

### 4.1 How IDs Are Generated

**Alert IDs**:
```python
# app/models/alert.py
@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: UUID = field(default_factory=uuid4)
```
- `uuid4()` generates random UUIDs
- **Not deterministic** across runs

**Incident IDs**:
```python
# app/incident/incident_service.py
incident = Incident(
    incident_id=uuid4(),  # generated in Incident.__post_init__
    ...
)
```
- `uuid4()` generates random UUIDs
- **Not deterministic** across runs

**Assessment IDs**:
```python
# app/models/context.py
assessment_id: UUID = field(default_factory=uuid4)
```
- `uuid4()` generates random UUIDs
- **Not deterministic** across runs

### 4.2 Impact on Replay Comparison

**Current evaluation framework** (from tests):
- `test_live_and_replay_priority_equivalent` compares `priority`, `severity`, `contextual_confidence`, `detector_confidence`, `supporting_evidence`, `contradictory_evidence`, `investigation_pivots`, `entity_context`
- **Does NOT compare `alert_id` or `incident_id`**
- Tests explicitly pop `assessment_id` and `created_at` before comparison

**File**: `tests/test_phase474_alert_prioritization.py`
```python
d1.pop("assessment_id")
d2.pop("assessment_id")
d1.pop("created_at")
d2.pop("created_at")
assert d1 == d2
```

### 4.3 Can Incident IDs Make Identical Runs Appear Different?

**Yes, currently**:
- If replay generated incidents, `incident_id` would be random
- Two replay runs of the same log would produce different `incident_id` values
- This would break exact-ID comparison

**However**:
- The existing evaluation framework already normalizes identifiers by excluding `assessment_id`, `created_at`, and implicitly `alert_id`/`incident_id`
- Semantic comparison (severity, confidence, evidence) is the established pattern

### 4.4 Deterministic ID Possibility

**Current state**: Deterministic IDs are **not possible** with the current `uuid4()` implementation.

**Smallest future solution** (if needed):
- Add an optional `seed` parameter to `Alert`, `Incident`, and `ContextualAssessment`
- Use `uuid5(namespace, name)` with deterministic inputs when seed is provided
- Default to `uuid4()` for backward compatibility

**Recommendation**: Do NOT implement deterministic IDs in Phase 4.8.4. The existing evaluation framework already handles this by normalizing identifiers.

---

## 5. Isolation Analysis

### 5.1 Required Isolation Guarantees

```
Live Application
    ├── IncidentService A (live state)
    ├── AlertQueue A (live state)
    └── DecisionEngine A (wired to A)

Replay Run 1
    ├── IncidentService B (isolated)
    ├── EntityCorrelationService B (isolated)
    └── DecisionEngine B (wired to B)

Replay Run 2
    ├── IncidentService C (isolated)
    ├── EntityCorrelationService C (isolated)
    └── DecisionEngine C (wired to C)
```

### 5.2 Compatibility with Existing DI Architecture

**Current DI pattern**:
```python
# app/core/application.py
self._container.register_singleton(
    DecisionEngine,
    lambda: DecisionEngine(
        incident_service=self._container.resolve(IncidentService),
        entity_correlation_service=self._container.resolve(EntityCorrelationService),
    ),
)
```

**Replay pattern** (already supported):
```python
# Replay constructs its own DecisionEngine
replay_engine = ReplayEngine(
    log_path=log_file,
    decision_engine=DecisionEngine(
        incident_service=IncidentService(),  # isolated
        entity_correlation_service=EntityCorrelationService(),  # isolated
    ),
    intelligence_service=ContextualIntelligenceService(...),
)
```

**Conclusion**: The existing constructor injection pattern **already supports** isolated replay. No DI container changes are needed.

### 5.3 State Leakage Risks

| Risk | Current State | After Phase 4.8.4 |
|------|---------------|-------------------|
| Live IncidentService polluted by replay | N/A (not used) | Eliminated (isolated service) |
| Replay observes live incident state | N/A (not used) | Eliminated (isolated service) |
| Multiple replay runs influence each other | N/A (not used) | Eliminated (isolated services) |
| AlertQueue contaminated by replay | Already isolated | Remains isolated |
| Providers dispatched during replay | Already isolated | Remains isolated |

### 5.4 Concurrency Risks

**Current**: No concurrency risk because replay does not share state with live processing.

**After Phase 4.8.4**: No new concurrency risk if:
- Each replay run constructs its own `IncidentService` and `EntityCorrelationService`
- No shared mutable state between replay and live

---

## 6. Existing Replay Parity Tests

### 6.1 Tests Proving Detection Result Parity

**File**: `tests/test_temporal_equivalence.py`
- `test_live_replay_equivalence` — Verifies temporal engine produces equivalent results
- `test_replay_preserves_source_record_id` — Verifies event identity preservation
- `test_replay_duplicate_source_record_id` — Verifies duplicate handling

### 6.2 Tests Proving Alert Parity

**File**: `tests/test_phase472_decision_alert_hardening.py`
- `test_same_inputs_produce_equivalent_alerts` — Compares live vs replay assessments

**File**: `tests/test_phase473_alert_presentation.py`
- `test_live_and_replay_produce_equivalent_assessment` — Full assessment comparison
- `test_alert_fields_are_equivalent_between_live_and_replay` — Field-by-field comparison

**File**: `tests/test_phase474_alert_prioritization.py`
- `test_live_and_replay_priority_equivalent` — Priority/severity/confidence comparison

### 6.3 Tests Covering Specific Aspects

| Aspect | Test | File |
|--------|------|------|
| Detection results | `test_live_replay_equivalence` | `test_temporal_equivalence.py` |
| Severity | `test_live_and_replay_priority_equivalent` | `test_phase474_alert_prioritization.py` |
| Priority | `test_live_and_replay_priority_equivalent` | `test_phase474_alert_prioritization.py` |
| Contextual assessment | `test_live_and_replay_produce_equivalent_assessment` | `test_phase473_alert_presentation.py` |
| Deduplication | `test_legacy_cooldown_still_suppresses_identical_detection` | `test_phase472_decision_alert_hardening.py` |
| Incident correlation | **NONE** | — |
| Entity correlation | **NONE** | — |

### 6.4 Missing Coverage for Phase 4.8.4

1. **Replay with isolated IncidentService** — No tests exist
2. **Live IncidentService unaffected by replay** — No tests exist
3. **Multiple replay runs isolation** — No tests exist
4. **Entity correlation during replay** — No tests exist
5. **Alert.incident_id in replay** — No tests exist
6. **Repeated replay semantic equivalence** — Partial (assessments only, not incidents)

---

## 7. Recommended Architecture

### 7.1 Recommendation: Isolated Services via Constructor Injection

**Approach**:
1. `ReplayEngine` accepts optional `IncidentService` and `EntityCorrelationService`
2. When provided, `ReplayEngine` constructs a `DecisionEngine` wired to these isolated services
3. When not provided, behavior remains unchanged (backward compatible)

**Why this is preferable**:

| Alternative | Pros | Cons |
|-------------|------|------|
| **Isolated services (recommended)** | Minimal changes, existing DI pattern, full isolation | Slightly more constructor params |
| Share live services | Simpler code | State leakage, non-deterministic |
| Disable incidents in replay | Simplest | No semantic parity |
| New ReplayDecisionEngine | Clean separation | Unnecessary abstraction |

### 7.2 Implementation Sketch

```python
# app/replay/replay_engine.py
class ReplayEngine:
    def __init__(
        self,
        log_path: str | Path,
        feature_extractor: FeatureExtractor | None = None,
        detection_manager: DetectionManager | None = None,
        temporal_engine: TemporalEngine | None = None,
        beaconing_detector: BeaconingDetector | None = None,
        intelligence_service: ContextualIntelligenceService | None = None,
        decision_engine: DecisionEngine | None = None,
        incident_service: IncidentService | None = None,  # NEW
        entity_correlation_service: EntityCorrelationService | None = None,  # NEW
    ) -> None:
        # ... existing code ...
        self._incident_service = incident_service
        self._entity_correlation_service = entity_correlation_service
        
        # Construct isolated DecisionEngine if not provided
        if decision_engine is None and (intelligence_service is not None):
            if incident_service is not None and entity_correlation_service is not None:
                self._decision_engine = DecisionEngine(
                    incident_service=incident_service,
                    entity_correlation_service=entity_correlation_service,
                )
            else:
                self._decision_engine = DecisionEngine()
        else:
            self._decision_engine = decision_engine
```

### 7.3 Usage Example

```python
# Isolated replay with incident correlation
replay_engine = ReplayEngine(
    log_path=log_file,
    temporal_engine=TemporalEngine(...),
    beaconing_detector=BeaconingDetector(...),
    intelligence_service=ContextualIntelligenceService(...),
    incident_service=IncidentService(),  # isolated
    entity_correlation_service=EntityCorrelationService(),  # isolated
)
alerts = replay_engine.run()

# Verify isolation
assert live_incident_service.get_incident_count() == 0
assert len(replay_incident_service.list_incidents()) > 0
```

---

## 8. Required Code Changes

### 8.1 Files to Modify

| File | Change |
|------|--------|
| `app/replay/replay_engine.py` | Add `incident_service` and `entity_correlation_service` parameters; construct isolated `DecisionEngine` when needed |

### 8.2 Files to Create

| File | Purpose |
|------|---------|
| `tests/test_replay_incident_isolation.py` | Tests for replay incident isolation |

### 8.3 Files to NOT Modify

- `app/decision_engine/decision_engine.py` — Already supports optional incident services
- `app/incident/incident_service.py` — No changes needed
- `app/correlation/entity_correlation_service.py` — No changes needed
- `app/core/application.py` — No changes needed (replay is separate from live)
- `app/alerting/alert_manager.py` — No changes needed
- `app/lifecycle/queue.py` — No changes needed

---

## 9. Test Plan

### 9.1 Required Tests

| # | Test | Purpose |
|---|------|---------|
| 1 | `test_replay_creates_isolated_incident_state` | Replay creates incidents in isolated service |
| 2 | `test_live_incident_service_unaffected_by_replay` | Live IncidentService has no replay incidents |
| 3 | `test_replay_run_a_does_not_affect_run_b` | Two replay runs use separate incident state |
| 4 | `test_entity_correlation_works_during_replay` | Entity grouping works in replay |
| 5 | `test_repeated_replay_produces_equivalent_semantic_results` | Same log → same severity/priority/evidence |
| 6 | `test_incident_ids_are_normalized_for_comparison` | Comparison ignores random IDs |
| 7 | `test_alert_queue_untouched_by_replay` | Queue remains empty after replay |
| 8 | `test_providers_untouched_by_replay` | No provider dispatch during replay |
| 9 | `test_existing_replay_behavior_compatible` | Backward compatibility with existing tests |

### 9.2 Test Details

**Test 1: Replay creates isolated incident state**
```python
def test_replay_creates_isolated_incident_state(tmp_path):
    # Create log with beaconing events
    # Run replay with isolated IncidentService
    # Verify incidents were created in replay service
    # Verify live service has no incidents
```

**Test 2: Live IncidentService unaffected by replay**
```python
def test_live_incident_service_unaffected_by_replay(tmp_path):
    # Create live IncidentService with existing incidents
    # Run replay with separate isolated service
    # Verify live incidents are unchanged
```

**Test 3: Multiple replay runs isolation**
```python
def test_replay_run_a_does_not_affect_run_b(tmp_path):
    # Run replay twice with separate services
    # Verify each run has its own incidents
    # Verify incidents are not shared
```

**Test 4: Entity correlation during replay**
```python
def test_entity_correlation_works_during_replay(tmp_path):
    # Create log with multiple alerts for same entity
    # Run replay with EntityCorrelationService
    # Verify alerts are grouped by entity
```

**Test 5: Repeated replay semantic equivalence**
```python
def test_repeated_replay_produces_equivalent_semantic_results(tmp_path):
    # Run replay twice on same log
    # Compare semantic fields (severity, priority, confidence)
    # Ignore random IDs
```

**Test 6: Incident ID normalization**
```python
def test_incident_ids_are_normalized_for_comparison(tmp_path):
    # Run replay twice
    # Verify incident_ids differ (random)
    # Verify semantic fields are identical
```

**Test 7: AlertQueue untouched**
```python
def test_alert_queue_untouched_by_replay(tmp_path):
    # Create live AlertQueue with alerts
    # Run replay
    # Verify queue is unchanged
```

**Test 8: Providers untouched**
```python
def test_providers_untouched_by_replay(tmp_path):
    # Create provider that tracks deliveries
    # Run replay
    # Verify no deliveries occurred
```

**Test 9: Backward compatibility**
```python
def test_existing_replay_behavior_compatible(tmp_path):
    # Run existing replay tests
    # Verify all pass without modification
```

---

## 10. Scope Boundary

### 10.1 What Phase 4.8.4 Implementation MUST Include

1. `ReplayEngine` accepts optional `IncidentService` and `EntityCorrelationService`
2. When provided, `ReplayEngine` constructs an isolated `DecisionEngine`
3. Alerts generated during replay have `incident_id` set when entity context exists
4. Isolated services do not affect live state
5. Tests for all above behaviors

### 10.2 What Phase 4.8.4 Implementation MUST NOT Include

- **No changes to `DecisionEngine`** — Already supports optional services
- **No changes to `IncidentService`** — Already supports isolated operation
- **No changes to `EntityCorrelationService`** — Already deterministic
- **No changes to `AlertQueue`** — Already isolated from replay
- **No changes to `AlertManager`** — Not used by replay
- **No changes to providers** — Not used by replay
- **No persistence layer** — Out of scope
- **No REST API** — Out of scope
- **No UI** — Out of scope
- **No deterministic ID generation** — Existing evaluation framework normalizes IDs
- **No Application container changes** — Replay is separate from live DI
- **No new external dependencies** — Use existing services

---

## 11. Architectural Invariants Confirmed

| Invariant | Status |
|-----------|--------|
| DetectionResult semantics | ✅ Confirmed unchanged |
| Detector confidence | ✅ Confirmed unchanged |
| ContextualAssessment semantics | ✅ Confirmed unchanged |
| Contextual confidence | ✅ Confirmed unchanged |
| Alert severity | ✅ Confirmed unchanged |
| Alert priority | ✅ Confirmed unchanged |
| Alert lifecycle | ✅ Confirmed unchanged |
| AlertFingerprint | ✅ Confirmed unchanged |
| Deduplication semantics | ✅ Confirmed unchanged |
| EntityCorrelationService algorithm | ✅ Confirmed unchanged |
| Alert.incident_id authoritative | ✅ Confirmed unchanged |
| IncidentService ownership | ✅ Confirmed unchanged |
| AlertQueue capacity | ✅ Confirmed unchanged |
| Provider behavior | ✅ Confirmed unchanged |
| Live AlertManager behavior | ✅ Confirmed unchanged |
| No persistence | ✅ Confirmed no change |
| No REST API | ✅ Confirmed no change |
| No UI | ✅ Confirmed no change |
| No external dependencies | ✅ Confirmed no change |
| Replay isolation from queue | ✅ Confirmed by existing test |
| Replay isolation from providers | ✅ Confirmed by design |

---

## 12. Key Findings Summary

1. **Replay is already isolated** from `AlertQueue`, `AlertManager`, and providers
2. **Replay does not currently use** `IncidentService` or `EntityCorrelationService`
3. **DecisionEngine already supports** optional incident services via constructor injection
4. **IDs are random** (`uuid4()`) — comparison framework already normalizes by excluding them
5. **Minimal change required** — add two optional parameters to `ReplayEngine`
6. **No DI container changes needed** — replay constructs its own services
7. **Existing tests prove semantic parity** for detection, assessment, severity, priority
8. **Gap**: No tests for incident correlation during replay

---

**RESEARCH COMPLETE — STOP FOR REVIEW**

## Related Documents

- [[Architecture]]
- [[PHASE4.8.4_REPORT]]
- [[CURRENT_STATE]]
