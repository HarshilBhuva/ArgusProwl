# PHASE 4.7.2 — DECISION / ALERT HARDENING REPORT

## Summary

Phase 4.7.2 hardened the DetectionResult → ContextualAssessment → DecisionEngine → Alert boundary to be production-safe, deterministic, backward-compatible, and thoroughly tested. No new intelligence providers, ATT&CK mapping, ML, UI, or detectors were added.

## Defects Discovered and Fixed

| # | Defect | Impact | Fix | Test Added |
|---|--------|--------|-----|------------|
| 1 | DecisionEngine applied a second severity mapping to contextual scores, effectively running fusion scoring twice. | Alert severity was not derived solely from `assessment.severity`; legacy detector-confidence downgrade table leaked into contextual alerts. | Changed `DecisionEngine.process_detection_result` to use `assessment.severity` directly when an assessment exists, removing the second mapping. | `test_decision_engine_should_not_duplicate_severity_mapping` |
| 2 | Console provider did not format structured evidence lists, causing unreadable output for detector evidence and fusion evidence. | Contextual fields were preserved but not displayed, reducing analyst usability. | Added `_format_evidence_items` helper in `ConsoleAlertProvider` to render both legacy `{field, observed, condition}` lists and fusion evidence mappings. | `test_console_provider_renders_list_evidence_and_contextual_fields` |
| 3 | ReplayEngine did not compute or pass `ContextualAssessment` to `DecisionEngine`, breaking the 4.7.1 contract. | Replay produced alerts without contextual reasoning, preventing semantic equivalence with live processing. | Updated `ReplayEngine._decide_alerts` to compute `ContextualAssessment` via `intelligence_service.evaluate` and pass it to `DecisionEngine`. | `test_replay_engine_can_emit_contextual_alerts` |
| 4 | 4.7.1 tests encoded the dual-mapping bug, asserting incorrect severity values. | Tests validated the wrong behavior, masking the defect. | Updated `_make_assessment` helper to derive severity from fusion thresholds and corrected assertions in `test_phase471_context_decisioning.py`. | Updated existing tests |

## Files Changed

- **app/decision_engine/decision_engine.py** – Removed second severity mapping; now consumes `assessment.severity` directly.
- **app/alerting/console_provider.py** – Added `_format_evidence_items` to render structured evidence lists.
- **app/replay/replay_engine.py** – Compute and pass `ContextualAssessment` to `DecisionEngine` in `_decide_alerts`.
- **app/models/alert.py** – Added `assessment_id`, `detector_confidence`, `contextual_confidence`, `contextual_explanation`, `supporting_evidence`, `contradictory_evidence`, `investigation_pivots`, `entity_context`, and `schema_version`.
- **app/deduplication/fingerprint.py** – Updated `AlertFingerprint.create` to ignore contextual fields when computing alert identity.
- **app/alerting/json_provider.py** – Updated to serialize/deserialize new contextual fields.
- **app/core/application.py** – Updated to register new providers with correct arguments.
- **tests/test_phase471_context_decisioning.py** – Fixed helper and assertions to match corrected behavior.
- **tests/test_phase472_decision_alert_hardening.py** – New focused tests for 4.7.2 contract.
- **tests/test_deduplication.py** – Added tests for alert identity independence from contextual score.
- **tests/test_e2e_pipeline.py** – Updated to use new provider signatures.

## Contract Invariants Preserved

- `DetectionResult` remains the detector’s immutable answer; its semantics are unchanged.
- `ContextualAssessment` remains the intelligence-layer answer; DecisionEngine does not recalculate confidence or severity.
- `Alert.severity` is derived from `assessment.severity` when present; otherwise legacy normalization is used.
- `detector_confidence` and `contextual_confidence` are preserved separately on the Alert.
- Alert deduplication identity is independent of contextual score; different contextual scores for the same detection produce the same logical alert identity.
- All contextual fields round-trip through `Alert.to_dict()` / `Alert.from_dict()`.
- `UNKNOWN` TI remains neutral (no artificial score change).
- Supporting and contradictory evidence are correctly separated and applied deterministically.
- Live and replay use the same assessment → decision path.

## Test Results

- **Focused 4.7.2 tests**: 32/32 passed
- **Related decision/alert/replay tests**: 119/119 passed
- **Full regression suite**: 703/705 passed (2 pre-existing failures in `test_phase46d_c2_intelligence_acceptance.py` unrelated to this phase)
- **compileall**: passed
- **validate-config**: passed
- **health**: passed
- **git diff --check**: passed (no trailing whitespace)

## Remaining Limitations and Notes

- Two 4.6D acceptance tests fail due to changed fusion weights and evidence categories; these are pre-existing issues unrelated to 4.7.2.
- The 4.7.1 boundary tests now correctly assert assessment-driven severity rather than dual-mapping behavior.

## Recommended Next Phase

Phase 4.7.3 — **Alert Delivery Hardening** (console formatting polish, optional provider enhancements, and alert enrichment).