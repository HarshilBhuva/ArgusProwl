# Phase 5.1.6 — Baseline Evidence & Analyst Context Implementation Report

## 1. Research Findings

### Existing Contracts Inspection

| Component | Current State | Gap Identified |
|-----------|---------------|----------------|
| `BaselineClassificationResult` | Has classification, maturity, count, timestamps | **NO explanation of WHY** |
| `EntityBehaviorService` | Has `classify_and_record()`, `get_baseline_classification()` | **NO evidence generation** |
| `EntityBehaviorDetector` | Produces `DetectionResult` with evidence | **NO baseline context** |
| Console Provider | Shows behavioral summary | **NO baseline reasoning** |
| JSON Provider | Serializes alert dict | **NO baseline evidence** |

### What Analysts Currently See
- Classification enum value (e.g., `baseline_established`)
- Profile maturity state
- Observation count
- Timestamps

### What Analysts Need
- **Reason codes**: Explicit, stable explanations for WHY a classification occurred
- **Deterministic explanations**: Derived from structured data, not free-form generation
- **Bounded context**: Top comparison values, threshold context
- **Provenance**: Clear audit trail of classification decision

## 2. Selected Capability

### Bounded Baseline Evidence with Explicit Reason Codes

**Why this capability:**
1. **Smallest high-value addition**: Adds explainability without changing detection semantics
2. **Deterministic**: Evidence derived entirely from structured profile state
3. **Bounded**: Max 5 comparison values, 128-char value limit, SHA-256 hashing for oversized values
4. **Auditable**: Stable reason codes enable consistent analysis across sessions
5. **No scope creep**: Does not modify alert decision, severity, priority, or confidence

**Why alternatives were deferred:**
- **ML-based anomaly scoring**: Requires training data, introduces non-determinism
- **Risk scoring engine**: Changes alert semantics, violates hard boundary
- **Unbounded history retention**: Violates resource bounds principle
- **Graph database integration**: Out of scope for this phase
- **Free-form explanation generation**: Non-deterministic, hard to audit

## 3. Files Changed

| File | Change | Description |
|------|--------|-------------|
| `app/behavior/baseline_evidence.py` | **NEW** | BaselineEvidence dataclass, BaselineReasonCode enum |
| `app/behavior/__init__.py` | Modified | Added baseline evidence exports |
| `app/behavior/entity_behavior_service.py` | Modified | Added `generate_evidence()` and `generate_evidence_for_classification()` methods |
| `tests/test_baseline_evidence.py` | **NEW** | 26 comprehensive evidence tests |

**Summary**: 2 new files, 2 modified files, ~650 net additions

## 4. New/Changed Contracts

### BaselineReasonCode Enum
```python
class BaselineReasonCode(Enum):
    NO_PROFILE = "no_profile"
    PROFILE_WARMING = "profile_warming"
    PROFILE_STALE = "profile_stale"
    VALUE_NEW = "value_new"
    VALUE_RARE = "value_rare"
    VALUE_ESTABLISHED = "value_established"
    VALUE_COUNT_AT_THRESHOLD = "value_count_at_threshold"
    VALUE_COUNT_BELOW_THRESHOLD = "value_count_below_threshold"
    VALUE_COUNT_ABOVE_THRESHOLD = "value_count_above_threshold"
    MATURITY_INSUFFICIENT_OBSERVATIONS = "maturity_insufficient_observations"
    MATURITY_INSUFFICIENT_AGE = "maturity_insufficient_age"
```

### BaselineEvidence Dataclass
```python
@dataclass(frozen=True, slots=True)
class BaselineEvidence:
    reason_code: BaselineReasonCode
    classification: str
    profile_maturity: str
    value_count: int
    rare_threshold: int
    observation_count: int
    maturity_min_observations: int
    maturity_window_seconds: float
    first_seen: datetime | None
    last_seen: datetime | None
    top_comparison_values: list[tuple[str, int]]  # Max 5 values
    explanation: str  # Deterministic narrative
```

### EntityBehaviorService New Methods
```python
def generate_evidence(self, result: BaselineClassificationResult) -> BaselineEvidence | None
def generate_evidence_for_classification(self, entity_type, entity_id, dimension, dimension_value, processing_time=None) -> BaselineEvidence | None
```

## 5. Security & Resource Bounds

| Constraint | Implementation |
|------------|----------------|
| Max comparison values | 5 (hard limit in `__post_init__`) |
| Max value length | 128 chars (SHA-256 hash for oversized) |
| No unbounded lists | `top_comparison_values` bounded to 5 |
| No free-form text | Explanation derived deterministically from structured fields |
| Immutable evidence | `frozen=True` dataclass |
| Thread-safe | Evidence generation uses existing service lock |

## 6. Replay/Live Behavior

- **Deterministic**: Same input produces same evidence
- **Replay parity**: Live and replay services produce identical evidence for identical event streams
- **No clock dependency**: Evidence derived from profile state, not wall clock

## 7. Focused Test Count

### New Evidence Tests: 26
| Test Class | Tests |
|------------|-------|
| TestBaselineEvidenceModels | 3 (enum values, immutability, serialization) |
| TestEvidenceFactoryMethods | 6 (all 5 factory methods + stale) |
| TestEvidenceBoundedValues | 4 (bounded list, oversized hash, threshold reasons) |
| TestEvidenceDeterministic | 2 (deterministic explanation, serialization) |
| TestEvidenceIntegration | 5 (all classifications, backward compat) |
| TestEvidenceReplayParity | 1 (live/replay parity) |
| TestEvidenceConcurrency | 1 (thread-safe generation) |
| TestEvidenceOversizedValues | 1 (oversized value handling) |
| TestEvidenceEmptyProfile | 1 (missing profile returns None) |

## 8. Full-Suite Result

```
1632 passed in 11.69s
```

All existing tests pass. No regressions introduced.

## 9. Validation Results

| Check | Result |
|-------|--------|
| `compileall` | PASS |
| `pytest -q` | 1632 passed |
| `main.py validate-config` | Configuration valid |
| `main.py health` | System HEALTHY |
| `git diff --check` | No whitespace errors |

## 10. Remaining Limitations

Phase 5.1.6 explicitly does **NOT** implement:
- Evidence integration into alert metadata
- Console/JSON provider display of evidence
- Evidence persistence
- Analyst feedback on evidence quality
- Cross-entity evidence correlation
- Evidence-based alert prioritization

These remain out of scope for this phase.

## 11. Phase 5.1.7 Scope Boundary

**Recommended next phase:**
- Integrate baseline evidence into `Alert.metadata`
- Update console/JSON providers to display evidence
- Add evidence to `DetectionResult` for entity behavior detections
- Consider evidence-based filtering/sorting

**Hard boundaries for 5.1.7:**
- Do NOT modify alert severity/priority/confidence
- Do NOT implement evidence-based alert generation
- Do NOT add persistence for evidence
- Do NOT modify correlation/incident architecture

---

PHASE 5.1.6 ANALYST CONTEXT HARDENING COMPLETE — READY FOR REVIEW

## Related Documents

- [[Architecture]]
- [[CURRENT_STATE]]
