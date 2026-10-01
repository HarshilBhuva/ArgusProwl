# PHASE 4.7.4 — ALERT PRIORITIZATION REPORT

## Summary

Phase 4.7.4 added a minimal, deterministic **operational alert-priority layer** on top of the existing `DetectionResult → ContextualAssessment → DecisionEngine → Alert` architecture. Priority is an analyst triage ordering signal derived solely from the final alert severity. It is explicitly NOT a confidence or risk score, and it does not participate in alert fingerprint identity.

## 1. Design Decisions

### Priority Contract
- **Enum**: `AlertPriority(str, Enum)` with values `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.
- **Mapping**: Pure function `determine_alert_priority(severity)` maps `Severity` → `AlertPriority`:
  - `Severity.INFO` → `AlertPriority.LOW`
  - `Severity.LOW` → `AlertPriority.LOW`
  - `Severity.MEDIUM` → `AlertPriority.MEDIUM`
  - `Severity.HIGH` → `AlertPriority.HIGH`
  - `Severity.CRITICAL` → `AlertPriority.CRITICAL`
- **No contextual adjustment**: Priority is derived only from severity. No TI verdict, evidence weight, or confidence value influences priority. This prevents priority from becoming a second fusion score.

### Alert Model Extension
- Added optional `priority: AlertPriority | None = None` field to `Alert`.
- `to_dict()` serializes priority as string value (or `None` for legacy).
- `from_dict()` deserializes priority from string (or `None` for backward compatibility).
- Legacy alerts (no assessment) receive a deterministic priority derived from their severity.

### DecisionEngine Integration
- `DecisionEngine.process_detection_result()` calls `determine_alert_priority(normalized_severity)` exactly once when constructing the `Alert`.
- No recalculation of contextual confidence, no re-run of fusion, no second severity mapping.

### Deduplication Invariant
- Priority is **not** included in the `AlertFingerprint` identity fields.
- Two alerts with identical rule + source + entity context but different priorities produce the same fingerprint.
- Explicit regression test added: `test_different_priority_same_fingerprint`.

## 2. Files Changed

| File | Change |
|---|---|
| `app/constants/priority.py` | **New** — `AlertPriority` enum with `from_string()` and `order` property |
| `app/constants/__init__.py` | Export `AlertPriority` |
| `app/decision_engine/priority.py` | **New** — `determine_alert_priority(severity)` pure function |
| `app/decision_engine/decision_engine.py` | Import and apply priority on alert construction |
| `app/models/alert.py` | Add `priority` field; update `to_dict()` and `from_dict()` |
| `app/alerting/console_provider.py` | Display `Priority:` line in console output |
| `tests/test_phase474_alert_prioritization.py` | **New** — 43 focused tests |

## 3. Integration Points

- **DecisionEngine**: Priority assigned exactly once during `process_detection_result()`, after severity normalization, before deduplication.
- **ConsoleProvider**: New `Priority:` line rendered between `Alert ID:` and confidence lines. Uses same color coding as severity.
- **JsonProvider**: No changes needed — delegates to `Alert.to_dict()` which now includes `priority`.
- **ReplayEngine**: No changes needed — uses the same `DecisionEngine.process_detection_result()` path as live processing.

## 4. Backward Compatibility

- Legacy alerts (no assessment) automatically receive a priority derived from their severity.
- `Alert` constructor accepts `priority=None` — no breaking change for existing callers.
- `Alert.from_dict()` handles missing `priority` key gracefully (returns `None`).
- JSON serialization of legacy alerts includes `"priority": null` when absent.
- No schema version bump required — `priority` is an optional field.

## 5. Deduplication Invariants Verified

| Test | Result |
|---|---|
| Different priority → same fingerprint | ✅ |
| Different severity → same fingerprint | ✅ |
| Different contextual_confidence → same fingerprint | ✅ |
| Different assessment_id → same fingerprint | ✅ |

## 6. Console Output Example

```
[CRITICAL]
Title: Th-Net-Beacon-001
Rule: TH-NET-BEACON-001
Alert ID: <uuid>
Priority: CRITICAL
Detector confidence: 0.92
Contextual confidence: 0.97
...
```

Legacy alert:
```
[HIGH]
Title: Port Scan Detected
Rule: port_scan
Alert ID: <uuid>
Priority: HIGH
Confidence: 0.80
...
```

## 7. JSON Output Example

```json
{
  "severity": "CRITICAL",
  "priority": "CRITICAL",
  "detector_confidence": 0.92,
  "contextual_confidence": 0.97,
  ...
}
```

Legacy alert:
```json
{
  "severity": "HIGH",
  "priority": "HIGH",
  "detector_confidence": null,
  "contextual_confidence": null,
  ...
}
```

## 8. Replay/Live Parity

Verified that identical telemetry through live and replay paths produces identical:
- `severity`
- `priority`
- `detector_confidence`
- `contextual_confidence`
- `supporting_evidence`
- `contradictory_evidence`
- `explanation`
- `investigation_pivots`
- `entity_context`

## 9. Focused Tests Added

`tests/test_phase474_alert_prioritization.py` — 43 tests covering:

| Test Class | Coverage |
|---|---|
| `TestPriorityEnumContract` | Enum values, ordering, parsing, invalid rejection |
| `TestSeverityToPriority` | All 5 severity→priority mappings |
| `TestContextualScenarios` | Malicious TI, benign env-wide, UNKNOWN TI, rare destination, conflicting evidence, priority ≠ second score |
| `TestLegacyAlerts` | Legacy path priority, serialization, JSON provider, console provider |
| `TestDeduplicationIndependence` | Priority/severity/confidence/assessment_id do not affect fingerprint |
| `TestPresentation` | Console and JSON display priority correctly |
| `TestReplayLiveParity` | Live and replay produce identical priority |
| `TestDeterminism` | Repeated runs and serialization round-trips |
| `TestAdversarialCases` | Boundary severities, missing assessment, missing entity context, historical timestamps |

## 10. Full Regression Result

```
============================= 771 passed in 4.52s ==============================
```

Up from 728 (43 new tests). Zero failures.

## 11. Compilation / Config / Health / Git

| Check | Result |
|---|---|
| `compileall` | Passed |
| `validate-config` | Configuration valid |
| `health` | HEALTHY |
| `git diff --check` | No trailing whitespace |

## 12. Architecture Impact

**Minimal.** Only two new production files and three modified files:

1. **`app/constants/priority.py`** — New enum
2. **`app/decision_engine/priority.py`** — New pure function
3. **`app/models/alert.py`** — Added optional `priority` field + serialization
4. **`app/decision_engine/decision_engine.py`** — One-line priority assignment
5. **`app/alerting/console_provider.py`** — One-section console output addition

**No changes to:**
- Detection logic
- EvidenceFusionEngine weights
- ContextualAssessment model
- AlertDeduplicationEngine fingerprint
- Replay engine
- JSON provider (delegates to Alert.to_dict)
- Any existing tests (all 728 existing tests pass)

## 13. Remaining Limitations

- Priority is a simple severity mapping; no operational tuning (e.g., time-of-day, analyst workload) is supported.
- No priority-based alert filtering or sorting at the provider level (ordering is left to consumers).
- Legacy alerts without severity information would have `priority=None` (not possible in current code since all alerts have severity).

## 14. Explicit Non-Goals

- No dashboard or UI
- No REST API for priority queries
- No database persistence of priority
- No external threat-intelligence API integration
- No new detectors
- No ML/LLM scoring
- No queue infrastructure
- No notification integrations
- No priority-based deduplication or suppression

## 15. Acceptance Criteria Verification

| Criterion | Status |
|---|---|
| Priority is explicit (enum) | ✅ |
| Priority is deterministic | ✅ |
| Priority is separate from confidence/risk scoring | ✅ |
| Contextual alerts work | ✅ |
| Legacy alerts work | ✅ |
| Priority survives JSON serialization | ✅ |
| Console displays priority | ✅ |
| Fingerprint identity unchanged | ✅ |
| Live/replay parity verified | ✅ |
| Focused adversarial tests pass (43/43) | ✅ |
| Full regression passes (771/771) | ✅ |
| Config validation passes | ✅ |
| Health check passes | ✅ |
| compileall passes | ✅ |
| git diff check passes | ✅ |

## Recommended Next Phase

Phase 4.7.5 — Consider adding priority-based alert sorting in the console provider, or implementing alert filtering by priority threshold. No new detectors, TI integrations, or architectural expansions are in scope for the immediate next phase.

## Related Documents

- [[Architecture]]
