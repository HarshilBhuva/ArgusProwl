# PHASE 4.8.4 REPORT — REPLAY INTEGRATION / EVALUATION ISOLATION

**Status**: Implementation Complete  
**Date**: 2026-09-02  
**Scope**: Replay incident correlation with isolated service instances

---

## 1. Summary

Phase 4.8.4 enables replay to reproduce entity/incident correlation semantics while guaranteeing that replay uses isolated incident state and cannot mutate or observe live incident state.

**Key Achievement**: Replay now supports incident-aware execution through constructor-injected isolated services, preserving all existing replay behavior and architecture.

---

## 2. Dependency Flow

```
ReplayEngine
    ↓
explicitly configured DecisionEngine
    ↓
isolated IncidentService
    +
isolated EntityCorrelationService
```

The implementation uses the existing constructor-injection architecture. No hidden shared/global state is constructed by ReplayEngine.

---

## 3. Implementation Changes

### 3.1 Files Modified

| File | Change |
|------|--------|
| `app/replay/replay_engine.py` | Added `incident_service` and `entity_correlation_service` parameters; automatic isolated DecisionEngine construction when services provided |

### 3.2 Files Created

| File | Purpose |
|------|---------|
| `tests/test_replay_incident_isolation.py` | 16 tests covering all isolation requirements |

### 3.3 Files NOT Modified

- `app/decision_engine/decision_engine.py` — Already supports optional incident services
- `app/incident/incident_service.py` — No changes needed
- `app/correlation/entity_correlation_service.py` — No changes needed
- `app/core/application.py` — No changes needed (replay is separate from live)
- `app/alerting/alert_manager.py` — No changes needed
- `app/lifecycle/queue.py` — No changes needed

---

## 4. Replay Dependency Flow

### 4.1 Constructor Injection Pattern

```python
# Isolated replay with incident correlation
replay_engine = ReplayEngine(
    log_path=log_file,
    temporal_engine=TemporalEngine(...),
    beaconing_detector=BeaconingDetector(...),
    intelligence_service=ContextualIntelligenceService(...),
    incident_service=IncidentService(),           # isolated
    entity_correlation_service=EntityCorrelationService(),  # isolated
)
alerts = replay_engine.run()
```

### 4.2 Automatic DecisionEngine Construction

When `incident_service` and `entity_correlation_service` are provided but `decision_engine` is not, ReplayEngine automatically constructs an isolated DecisionEngine:

```python
if decision_engine is None:
    if incident_service is not None and entity_correlation_service is not None:
        self._decision_engine = DecisionEngine(
            incident_service=incident_service,
            entity_correlation_service=entity_correlation_service,
        )
    elif intelligence_service is not None:
        self._decision_engine = DecisionEngine()
    else:
        self._decision_engine = None
```

### 4.3 Backward Compatibility

Existing callers that do not provide incident services continue to behave exactly as before:

```python
# Old behavior preserved
engine = ReplayEngine(log_path=log_file)
alerts = engine.run()  # No incidents created
```

---

## 5. Isolation Model

### 5.1 Service Isolation

Each replay execution receives isolated service instances:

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

### 5.2 State Leakage Prevention

| Risk | Status |
|------|--------|
| Live IncidentService polluted by replay | ✅ Eliminated (isolated service) |
| Replay observes live incident state | ✅ Eliminated (isolated service) |
| Multiple replay runs influence each other | ✅ Eliminated (isolated services) |
| AlertQueue contaminated by replay | ✅ Already isolated |
| Providers dispatched during replay | ✅ Already isolated |

### 5.3 No Live Service Sharing

The implementation explicitly verifies:
- Live `IncidentService` is never shared with replay
- Live `EntityCorrelationService` is never shared with replay
- Each replay run constructs its own service instances

---

## 6. Semantic Parity Behavior

### 6.1 Fields Compared

Replay equivalence tests compare the following stable semantic fields:

- `severity`
- `priority`
- `contextual_confidence`
- `detector_confidence`
- `supporting_evidence`
- `contradictory_evidence`
- `investigation_pivots`
- `entity_context`
- `incident_relationship` semantics

### 6.2 Nondeterministic IDs Ignored

The following fields are normalized/ignored in comparisons:

- `alert_id` (UUID4)
- `assessment_id` (UUID4)
- `incident_id` (UUID4)
- `created_at` (timestamp)

### 6.3 Entity Correlation

Uses the existing canonical `EntityCorrelationService.compute_entity_key()`:

```python
# Precedence:
# 1. host + process_name
# 2. host + dst_ip
# 3. host alone
# 4. dst_ip alone
# 5. stable fallback
```

`Alert.incident_id` remains the authoritative alert → incident relationship.

---

## 7. Nondeterministic ID Handling

**No deterministic UUID generation is implemented.** IDs remain UUID4/random.

Replay equivalence tests compare semantic fields and normalize/ignore nondeterministic identifiers. Differing random IDs are not treated as replay failures.

---

## 8. Tests Added

### 8.1 Test File

`tests/test_replay_incident_isolation.py` — 16 tests

### 8.2 Test Coverage

| Test | Coverage |
|------|----------|
| `test_replay_creates_incidents_in_isolated_service` | A. Replay creates isolated incidents |
| `test_replay_alerts_have_incident_id` | A. Alert.incident_id set |
| `test_live_incident_service_unaffected_by_replay` | B. Live state unaffected |
| `test_replay_does_not_consume_live_entity_mappings` | B. Entity mappings preserved |
| `test_run_a_does_not_affect_run_b` | C. Replay runs isolated |
| `test_same_entity_alerts_grouped_to_same_incident` | D. Entity correlation works |
| `test_canonical_entity_key_used` | D. Canonical key used |
| `test_no_duplicate_unrelated_incidents_for_same_entity` | D. No duplicate incidents |
| `test_repeated_replay_produces_equivalent_semantic_results` | E. Semantic equivalence |
| `test_incident_ids_are_normalized_for_comparison` | E. ID normalization |
| `test_alert_queue_untouched_by_replay` | F. Queue isolation |
| `test_replay_does_not_acknowledge_or_close_queue_alerts` | F. Queue lifecycle preserved |
| `test_providers_untouched_by_replay` | G. Provider isolation |
| `test_existing_replay_without_incident_services` | H. Backward compatibility |
| `test_existing_replay_with_explicit_decision_engine` | H. Explicit DI preserved |
| `test_existing_replay_tests_still_pass` | H. Existing tests pass |

---

## 9. Scope Boundaries

### 9.1 What Was Implemented

1. `ReplayEngine` accepts optional `IncidentService` and `EntityCorrelationService`
2. When provided, `ReplayEngine` constructs an isolated `DecisionEngine`
3. Alerts generated during replay have `incident_id` set when entity context exists
4. Isolated services do not affect live state
5. Tests for all above behaviors

### 9.2 What Was NOT Implemented (Out of Scope)

- REST API
- UI
- Persistence layer
- Database storage
- Distributed incident state
- Caching/indexing
- Deterministic UUID generation
- New scoring systems
- New correlation algorithms
- New deduplication behavior
- AlertQueue redesign
- AlertManager redesign
- Provider changes
- Application DI redesign
- Analyst workflow
- Investigation UX
- Multi-event/temporal detection

---

## 10. Validation Results

### 10.1 Compilation

```
.venv/bin/python -m compileall -q app tests main.py
✅ PASS — No syntax errors
```

### 10.2 Focused Tests

```
.venv/bin/pytest -q tests/test_replay_incident_isolation.py
✅ 16 passed in 1.38s
```

### 10.3 Full Suite

```
.venv/bin/pytest -q
✅ 1089 passed in 7.81s
```

### 10.4 Config Validation

```
.venv/bin/python main.py validate-config
✅ Configuration valid
```

### 10.5 Health Check

```
.venv/bin/python main.py health
✅ Overall Status: HEALTHY
```

### 10.6 Diff Check

```
git diff --check
✅ No whitespace errors
```

### 10.7 Files Changed

```
git diff --stat HEAD
app/replay/replay_engine.py | 43 ++++++++++++++++++++++++++++++++++++++++---
tests/test_replay_incident_isolation.py | (new file, 16 tests)
```

---

## 11. Architectural Impact

### 11.1 Minimal Changes

Only **1 production file** modified (`app/replay/replay_engine.py`), adding 40 lines of code.

### 11.2 No Breaking Changes

All existing replay behavior is preserved. The new parameters are optional and backward compatible.

### 11.3 No DI Container Changes

The live Application DI container is not modified. Replay remains separate from live processing.

### 11.4 No New Dependencies

Uses only existing services: `IncidentService`, `EntityCorrelationService`, `DecisionEngine`.

---

## 12. Isolation Verification

### 12.1 Live Service Not Shared

```python
# Verified: Live IncidentService is never passed to ReplayEngine
live_service = IncidentService()
replay_service = IncidentService()  # Separate instance

# Replay uses replay_service, not live_service
engine = ReplayEngine(
    log_path=log_file,
    incident_service=replay_service,  # Isolated
)
```

### 12.2 Multiple Replay Runs Isolated

```python
# Run A
run_a_service = IncidentService()
run_a_alerts = ReplayEngine(..., incident_service=run_a_service).run()

# Run B
run_b_service = IncidentService()  # Different instance
run_b_alerts = ReplayEngine(..., incident_service=run_b_service).run()

# Verified: run_a_alerts.incident_id != run_b_alerts.incident_id
```

### 12.3 Queue and Providers Untouched

```python
# Verified: AlertQueue not mutated
queue = AlertQueue()
initial_size = len(queue)
ReplayEngine(...).run()
assert len(queue) == initial_size

# Verified: No provider dispatch
console_deliveries = []
ReplayEngine(...).run()
assert len(console_deliveries) == 0
```

---

## 13. Conclusion

Phase 4.8.4 successfully implements replay integration with evaluation isolation. The implementation:

- ✅ Enables incident-aware replay through isolated services
- ✅ Preserves all existing replay behavior
- ✅ Guarantees no state leakage to live system
- ✅ Uses canonical entity correlation algorithm
- ✅ Handles nondeterministic IDs appropriately
- ✅ Passes all 1089 tests (including 16 new)
- ✅ Maintains backward compatibility
- ✅ Requires minimal code changes (1 file, +40 lines)

**PHASE 4.8.4 IMPLEMENTATION COMPLETE — STOP FOR REVIEW**

## Related Documents

- [[Architecture]]
- [[PHASE4.8.4_RESEARCH]]
