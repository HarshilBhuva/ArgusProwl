# Phase 5.1.7 — Baseline Evidence Integration Report

## 1. Research Findings

### Existing Contracts Inspection

| Component | Current State | Gap Identified |
|-----------|---------------|----------------|
| `BaselineEvidence` | Has `to_dict()` serialization | **NOT integrated into alert path** |
| `EntityBehaviorService` | Has `generate_evidence()` and `generate_evidence_for_classification()` | **NOT called by DecisionEngine** |
| `DecisionEngine` | Attaches `behavioral_summary` to `Alert.metadata` | **NO baseline evidence attachment** |
| Console Provider | Shows `behavioral_summary` | **NO baseline evidence display** |
| JSON Provider | Uses `Alert.to_dict()` | **NO baseline evidence in output** |

### What Analysts Currently See
- Behavioral summary (observation count, maturity, top values)
- Classification enum value (e.g., `baseline_established`)
- Profile maturity state
- Observation count
- Timestamps

### What Analysts Need
- **Reason codes**: Explicit, stable explanations for WHY a classification occurred
- **Deterministic explanations**: Derived from structured data, not free-form generation
- **Bounded context**: Top comparison values, threshold context
- **Provenance**: Clear audit trail of classification decision

## 2. Selected Integration Boundary

### Decision: Attach to `Alert.metadata["baseline_evidence"]`

**Why this boundary:**
1. **Follows existing pattern**: Same approach as `behavioral_summary` (Phase 5.1.2)
2. **Minimal intrusion**: No changes to alert core fields (severity, priority, confidence)
3. **Backward compatible**: Missing evidence serializes cleanly
4. **Read-only**: Evidence generation does not affect detection or decision logic
5. **Namespaced**: Clearly separated from detector evidence and behavioral summary

**Why alternatives were rejected:**
- **`DetectionResult.evidence`**: Would conflate detector evidence with baseline context
- **New `Alert.baseline_evidence` field**: Would require schema change, break backward compatibility
- **`Alert.metadata["baseline"]`**: Less explicit than `baseline_evidence`

## 3. Files Changed

| File | Change | Description |
|------|--------|-------------|
| `app/decision_engine/decision_engine.py` | Modified | Added `_get_baseline_evidence()` method; integrated into alert metadata |
| `app/alerting/console_provider.py` | Modified | Added `_format_baseline_evidence()` method; displays evidence section |
| `tests/test_phase517_baseline_evidence_integration.py` | **NEW** | 52 comprehensive integration tests |

**Summary**: 2 modified files, 1 new test file, ~200 net additions

## 4. Integration Details

### DecisionEngine Changes

```python
# New import
from app.behavior.baseline_evidence import BaselineEvidence

# New method
def _get_baseline_evidence(self, detection_result, event=None) -> BaselineEvidence | None:
    """Extract baseline evidence from entity behavior service."""
    # Extracts entity context from detection_result.metadata, evidence, or event
    # Calls generate_evidence_for_classification() on behavior service
    # Returns None if service unavailable or context missing
```

### Console Provider Changes

```python
# New display section
if isinstance(baseline_evidence, dict):
    lines.append("BASELINE EVIDENCE:")
    lines.extend(self._format_baseline_evidence(baseline_evidence))

# New formatting method
@staticmethod
def _format_baseline_evidence(evidence: dict[str, Any]) -> list[str]:
    """Format baseline evidence for console display."""
    # Displays: classification, reason_code, profile_maturity
    # Displays: value_count, rare_threshold, observation_count
    # Displays: explanation
```

### JSON Serialization

- Uses existing `Alert.to_dict()` method
- `BaselineEvidence.to_dict()` already returns JSON-safe dict
- No additional serialization changes needed

## 5. Security & Resource Bounds

| Constraint | Implementation |
|------------|----------------|
| Max comparison values | 5 (enforced in `BaselineEvidence.__post_init__`) |
| Max value length | 128 chars (SHA-256 hash for oversized) |
| No unbounded lists | `top_comparison_values` bounded to 5 |
| No free-form text | Explanation derived deterministically from structured fields |
| Immutable evidence | `frozen=True` dataclass |
| Thread-safe | Evidence generation uses existing service lock |
| Error handling | Returns None on any exception, never disrupts alert generation |

## 6. Replay/Live Behavior

- **Deterministic**: Same input produces same evidence
- **Replay parity**: Live and replay services produce identical evidence for identical event streams
- **No clock dependency**: Evidence derived from profile state, not wall clock
- **All classifications tested**: UNAVAILABLE, WARMING, NEW_VALUE, RARE_VALUE, ESTABLISHED

## 7. Decision Independence Proof

The following properties are proven unchanged by baseline evidence integration:

| Property | Status | Test |
|----------|--------|------|
| `Alert.severity` | Unchanged | `test_severity_unchanged_with_evidence` |
| `Alert.priority` | Unchanged | `test_priority_unchanged_with_evidence` |
| `detector_confidence` | Unchanged | `test_confidence_unchanged_with_evidence` |
| `contextual_confidence` | Unchanged | `test_confidence_unchanged_with_evidence` |
| Alert fingerprint | Unchanged | `test_fingerprint_unchanged_with_evidence` |
| Deduplication | Unchanged | `test_deduplication_unchanged_with_evidence` |
| `lifecycle_state` | Unchanged | `test_lifecycle_state_unchanged_with_evidence` |
| `incident_id` | Unchanged | `test_incident_assignment_unchanged_with_evidence` |
| Alert creation | Unchanged | `test_alert_creation_unchanged_with_evidence` |

## 8. Focused Test Count

### New Integration Tests: 52
| Test Class | Tests |
|------------|-------|
| TestEvidencePropagation | 3 (metadata attachment, missing service, missing context) |
| TestDecisionIndependence | 9 (severity, priority, confidence, fingerprint, dedup, lifecycle, incident, creation) |
| TestConsoleBaselineEvidence | 7 (show/hide, format, order, forbidden terms, missing fields, non-dict) |
| TestJsonSerialization | 5 (include/exclude, deterministic, datetime, backward compat) |
| TestReplayLiveParity | 2 (same stream, all classifications) |
| TestBoundedOutput | 3 (top values bounded, oversized hashed, explanation bounded) |
| TestDeterministicSerialization | 2 (deterministic, idempotent) |
| TestMissingEvidenceBackwardCompatibility | 3 (serialize, console, json) |
| TestAllClassificationTypes | 5 (unavailable, warming, new, rare, established) |
| TestSingleObservationSemantics | 8 (one observation, no increment, no mutation, first_seen, maturity, counts, classification, correspondence) |
| TestDimensionValueCorrectness | 2 (metadata first_value, evidence fallback) |
| TestErrorObservability | 2 (failure doesn't prevent alert, failure is logged) |
| TestReplayLiveProvenance | 2 (no second recording, crossing boundary) |

## 9. Full-Suite Result

```
1685 passed in 9.59s
```

All existing tests pass. No regressions introduced.

## 10. Validation Results

| Check | Result |
|-------|--------|
| `compileall` | PASS |
| `pytest -q` | 1685 passed |
| `main.py validate-config` | Configuration valid |
| `main.py health` | System HEALTHY |
| `git diff --check` | No whitespace errors |

## 11. Console Output Example

```
[INFO]
Title: First Seen Process
Rule: first_seen_process
Alert ID: 3885cd2c-85a2-4d9c-a444-01759fadb2b4
BEHAVIORAL CONTEXT:
  Entity: hostname/server01 [process_name]
  Observations: 11 across 2 distinct values
  Maturity: mature
BASELINE EVIDENCE:
  Classification: baseline_established (reason: value_established)
  Profile maturity: mature
  Value count: 10 (threshold: >2)
  Total observations: 11
  Value 'python.exe' for process_name on entity 'server01' is established. Historical count: 10 (threshold: >2). Profile has 11 total observation(s) over 9s window.
EVIDENCE:
  hostname: server01
  process_name: python
```

## 12. JSON Output Example

```json
{
  "alert_id": "3885cd2c-85a2-4d9c-a444-01759fadb2b4",
  "title": "First Seen Process",
  "severity": "INFO",
  "metadata": {
    "rule_id": "first_seen_process",
    "behavioral_summary": { ... },
    "baseline_evidence": {
      "reason_code": "value_established",
      "classification": "baseline_established",
      "profile_maturity": "mature",
      "value_count": 10,
      "rare_threshold": 2,
      "observation_count": 11,
      "maturity_min_observations": 5,
      "maturity_window_seconds": 0.1,
      "first_seen": "2026-09-04T10:00:00+00:00",
      "last_seen": "2026-09-04T10:00:09+00:00",
      "top_comparison_values": [["python.exe", 10]],
      "explanation": "Value 'python.exe' for process_name on entity 'server01' is established..."
    }
  }
}
```

## 13. Remaining Limitations

Phase 5.1.7 explicitly does **NOT** implement:
- Evidence-based alert prioritization
- Evidence-based severity adjustment
- Evidence persistence to storage
- Analyst feedback on evidence quality
- Cross-entity evidence correlation
- Evidence-based filtering/sorting

These remain out of scope for this phase.

## 14. Phase 5.1.8 Scope Boundary

**Recommended next phase:**
- Evidence-based alert prioritization (evidence influences priority ordering)
- Evidence persistence to storage backend
- Analyst feedback mechanism for evidence quality
- Cross-entity evidence correlation for pattern detection

**Hard boundaries for 5.1.8:**
- Do NOT modify alert severity/priority calculation logic
- Do NOT implement evidence-based alert generation
- Do NOT add evidence to correlation/incident architecture
- Do NOT modify deduplication fingerprint

---

PHASE 5.1.7 BASELINE EVIDENCE INTEGRATION COMPLETE — READY FOR REVIEW

## Related Documents

- [[Architecture]]
- [[CURRENT_STATE]]
