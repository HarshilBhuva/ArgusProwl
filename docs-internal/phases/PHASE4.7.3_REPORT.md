# PHASE 4.7.3 — ANALYST ALERT PRESENTATION & CONTRACT CLEANUP REPORT

## Summary

Phase 4.7.3 hardened the final alert delivery path so that a SOC analyst can immediately answer: **what happened, why it is suspicious, what supports that conclusion, what contradicts it, and what to investigate next.** The phase also resolved two pre-existing regression failures in the Phase 4.6D acceptance tests.

## 1. Regression Diagnosis — Phase 4.6D Failures

### Failure 1: `test_scenario_a_suspicious_c2_beacon`
- **Symptom**: `assert 'prevalence' in sup_categories` failed. Actual categories were `['temporal', 'attribution', 'reputation', 'execution_context']`.
- **Root cause**: `ContextualIntelligenceService.evaluate()` called `prevalence_tracker.get_prevalence()` **without** passing the event timestamp. The method defaulted to `datetime.now(UTC)`, which for historical test events (2026-08-31) fell outside the 2-hour sliding window. The tracker returned `dest_host_count=0`, so `is_rare_destination` was `False` and no prevalence evidence was emitted.
- **Fix**: Pass `event.timestamp` to `get_prevalence()` when an event is available.

### Failure 2: `test_scenario_d_conflicting_evidence`
- **Symptom**: `assert assessment.final_confidence == 0.97` failed with actual value `0.82`.
- **Root cause**: Same prevalence timestamp bug. Without the rare-destination weight (+0.15), the score was `0.92 + 0.10 + 0.10 - 0.30 = 0.82` instead of `0.92 + 0.10 + 0.15 + 0.10 - 0.30 = 0.97`.
- **Additional fix**: The test comment incorrectly stated `Base (0.85)` but the actual detector confidence for 24 perfect-interval observations is `0.92`. Updated the comment to reflect the correct value.

## 2. Actual Defects Found

| # | Defect | Impact | Fix |
|---|--------|--------|-----|
| 1 | `ContextualIntelligenceService.evaluate()` did not pass event timestamp to `prevalence_tracker.get_prevalence()` | Historical telemetry produced stale prevalence results; rare-destination evidence was silently dropped | Pass `event.timestamp` when available |
| 2 | Test comment in `test_scenario_d` had incorrect base confidence (0.85 vs actual 0.92) | Misleading documentation | Updated comment |

## 3. Console Provider Improvements

`ConsoleAlertProvider.send()` was restructured for analyst readability:

### New output contract
```
[HIGH]
Title: Suspicious C2 Beacon
Rule: TH-NET-BEACON-001
Alert ID: <uuid>
Detector confidence: 0.92
Contextual confidence: 0.97
Host: workstation-23
Process: powershell.exe (PID 4820)
Username: ACME\jdoe
Source IP: 192.168.1.105
Destination: 203.0.113.50:8443
WHY:
  The activity was detected as rule 'TH-NET-BEACON-001' with base detector
  confidence 0.92. Target entity context: host='workstation-23', ...
  Supporting context includes: ...
  Contradictory context includes: ...
  The resulting contextual confidence is 0.97 (CRITICAL).
SUPPORTING EVIDENCE:
  temporal: Base detector 'TH-NET-BEACON-001' matched with confidence 0.92.
  attribution: Network activity was attributed to process 'powershell.exe' (PID 4820).
  prevalence: Destination was observed on only 1 host(s) in local environment.
  reputation: Threat intelligence classifies indicator '203.0.113.50' as MALICIOUS...
  execution_context: Process 'powershell.exe' represents a script interpreter...
CONTRADICTORY EVIDENCE:
  (none, or listed separately)
INVESTIGATION PIVOTS:
  1. Inspect the parent process and ancestry of PID 4820...
  2. Search the environment for other host connections to target '203.0.113.50'.
  3. Inspect or decode the process command line arguments...
  4. Inspect network traffic volume and payload data for rare destination.
```

### Key changes
- Severity, title, and rule form the header
- `Detector confidence` and `Contextual confidence` are shown separately (no ambiguity)
- Entity context shows only non-None fields in analyst-friendly order (host → process → username → source IP → destination → domain)
- Contextual explanation is rendered under a clear `WHY:` heading
- Supporting and contradictory evidence are **never merged**; they have separate section headers
- Investigation pivots are rendered as a numbered list
- Legacy alerts (no assessment) remain readable with fallback metadata display
- No clutter from `None`, `[]`, or `"None"` values

## 4. JSON Provider

No changes were needed. `JsonAlertProvider._alert_to_dict()` already delegates to `Alert.to_dict()`, which preserves all contextual fields deterministically:
- `assessment_id`
- `detector_confidence`
- `contextual_confidence`
- `contextual_explanation`
- `supporting_evidence`
- `contradictory_evidence`
- `investigation_pivots`
- `entity_context`
- `severity`

Backward compatibility is maintained: legacy alerts serialize with `None`/`[]`/`""` defaults for optional contextual fields.

## 5. Deterministic Output Guarantees

Verified through focused tests:
- **Evidence ordering**: Categories are sorted by deterministic `category_order` map (`detector/temporal=0, attribution=1, prevalence=2, reputation/infrastructure=3, execution_context=4`)
- **Contradictory evidence ordering**: Same deterministic sort
- **Pivot ordering**: Generated in fixed order based on available entity context
- **Confidence formatting**: `round(..., 4)` before clamping ensures stable float representation
- **JSON serialization**: `Alert.to_dict()` produces identical output for identical inputs (excluding `assessment_id` and `created_at` which are intentionally unique per instance)

## 6. Replay Verification

`test_live_and_replay_produce_equivalent_assessment` and `test_alert_fields_are_equivalent_between_live_and_replay` verify that:
- Same telemetry → live → Alert
- Same telemetry → replay → Alert
produces equivalent:
- `rule_id`, `severity`, `detector_confidence`, `contextual_confidence`
- `supporting_evidence`, `contradictory_evidence`
- `investigation_pivots`, `entity_context`
- `explanation`

## 7. Focused Tests Added

`tests/test_phase473_alert_presentation.py` — 23 tests covering:

| Test Class | Coverage |
|---|---|
| `TestStrongSuspiciousBeacon` | A: CRITICAL severity, supporting evidence present, explanation present, pivots present, full alert fields |
| `TestBenignPeriodicTraffic` | B: INFO severity, contradictory evidence present, contextual reasoning visible |
| `TestUnknownIntelligence` | C: UNKNOWN ≠ BENIGN, no artificial adjustment, no reputation contradictory evidence |
| `TestConflictingEvidence` | D: Both evidence lists coexist, correct confidence (0.97), severity CRITICAL |
| `TestLegacyAlert` | E: Console and JSON work without assessment, no contextual fields |
| `TestContextualAlertRoundTrip` | F: Alert → JSON → Alert semantic preservation |
| `TestEmptyOptionalFields` | G: No `None`/`[]`/`"None"` clutter in output |
| `TestDeterministicOutput` | H: Evidence ordering, explanation, JSON serialization deterministic |
| `TestReplayLiveParity` | I: Live and replay produce equivalent assessments and alerts |

## 8. Full Regression Result

```
============================= 728 passed in 4.77s ==============================
```

Up from 705 (23 new tests). Zero failures.

## 9. Compilation / Config / Health / Git

| Check | Result |
|---|---|
| `compileall` | Passed |
| `validate-config` | Configuration valid |
| `health` | HEALTHY |
| `git diff --check` | No trailing whitespace |

## 10. Architecture Impact

**Minimal.** Only two production files were changed:

1. **`app/intelligence/service.py`** — Added `timestamp=event.timestamp if event else None` to the `get_prevalence()` call. This is a one-line fix that corrects the prevalence query to use the event's timestamp instead of wall-clock time.

2. **`app/alerting/console_provider.py`** — Restructured `send()` for analyst-friendly formatting. No new dependencies, no schema changes, no behavioral changes to the Alert model.

**No changes to:**
- Alert model schema
- DecisionEngine logic
- EvidenceFusionEngine logic
- PrevalenceTracker logic
- JSON provider
- Deduplication
- Replay engine

## 11. Remaining Limitations

- Console output is text-only; no structured machine-readable format from the console provider (by design — JSON provider handles that)
- Evidence weights are hardcoded in `EvidenceFusionEngine.__init__`; no external configuration for tuning
- No support for multi-detection correlation in the console output (correlation is handled at a higher level)
- The `WHY` section renders the full fusion explanation; it is not yet split into separate "Why suspicious" / "Why not suspicious" subsections

## 12. Files Changed

| File | Change |
|---|---|
| `app/intelligence/service.py` | Pass event timestamp to `get_prevalence()` |
| `app/alerting/console_provider.py` | Restructure console output for analyst readability |
| `tests/test_phase46d_c2_intelligence_acceptance.py` | Fix incorrect comment (0.85 → 0.92) |
| `tests/test_phase472_decision_alert_hardening.py` | Update assertions for new console formatting |
| `tests/test_phase473_alert_presentation.py` | **New** — 23 adversarial tests |

## 13. Acceptance Criteria Verification

| Criterion | Status |
|---|---|
| Two 4.6D failures resolved | ✅ |
| Full pytest suite green (728/728) | ✅ |
| Legacy alerts still work | ✅ |
| Contextual alerts work | ✅ |
| Detector confidence distinct from contextual confidence | ✅ |
| Severity correct (from assessment) | ✅ |
| WHY explanation reaches console | ✅ |
| Supporting evidence reaches console | ✅ |
| Contradictory evidence reaches console (separate) | ✅ |
| Investigation pivots reach console (numbered) | ✅ |
| JSON preserves contextual fields | ✅ |
| JSON round-trip succeeds | ✅ |
| Legacy JSON compatible | ✅ |
| Evidence ordering deterministic | ✅ |
| Output deterministic | ✅ |
| Replay/live contextual semantics equivalent | ✅ |
| No contextual data silently discarded | ✅ |
| No duplicate scoring introduced | ✅ |
| Deduplication identity unchanged | ✅ |
| No external network/TI integration added | ✅ |
| No UI/API/database/ML added | ✅ |
| compileall passes | ✅ |
| config validation passes | ✅ |
| health passes | ✅ |
| git diff check passes | ✅ |

## Recommended Next Phase

Phase 4.7.4 — Consider extending the console provider with optional structured JSON mode for machine consumption, or adding alert prioritization/scoring dashboards. No new detectors, TI integrations, or architectural expansions are in scope for the immediate next phase.

## Related Documents

- [[Architecture]]
