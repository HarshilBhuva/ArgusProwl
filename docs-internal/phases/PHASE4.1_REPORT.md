# Phase 4.1 — Detection Contract Definition Report

## 1. Files added

- `app/detection/contract/__init__.py`
- `app/detection/contract/operators.py`
- `app/detection/contract/conditions.py`
- `app/detection/contract/logical.py`
- `app/detection/contract/evidence.py`
- `app/detection/contract/rule.py`
- `app/detection/contract/factory.py`
- `tests/test_detection_contract.py`
- `docs-internal/PHASE4.1_REPORT.md`

## 2. Files modified

- `app/models/detection_result.py`
- `app/detection/rule_loader.py`
- `app/detection/base_detector.py`
- `app/detection/detectors/{connection_flood,failed_connections,horizontal_scan,long_connection,port_scan,syn_scan,vertical_scan}.py`
- `app/decision_engine/decision_engine.py`
- `tests/test_decision_engine.py`
- `rules/*.yaml`
- `docs/Architecture.md`

## 3. Files removed

None.

## 4. Existing detection architecture discovered

The repository already had the required live and replay-compatible runtime ownership:

```text
NormalizedEvent
  → FeatureExtractor
  → DetectionManager / DetectorRegistry / enabled detector classes
  → DetectionResult
  → DecisionEngine
  → AlertDeduplicationEngine
  → AlertManager
```

`NormalizedEvent` is the canonical post-parser telemetry envelope. `FeatureExtractor` produces `FeatureVector` instances. `DetectionManager` executes registered enabled detectors. Existing detectors produce `app.models.DetectionResult`, which flows to `DecisionEngine` and then alerting. Replay uses the same downstream detection path.

Existing concepts reused:

- `DetectionManager` remains the execution owner.
- `DetectionResult` remains the single runtime result model.
- `Severity` remains the detection-severity enum.
- Existing YAML rules remain configuration for the allow-listed detector classes.
- `NormalizedEvent.attributes` remains the location for source-specific data.

No event bus, rule bus, scheduler, worker framework, distributed execution layer, correlation state store, Sigma parser, or YARA integration was added.

## 5. DetectionRule contract

`app.detection.contract.DetectionRule` is the implementation-independent semantic rule model. It requires a stable `rule_id` and non-empty `name`, and declares:

- `description`
- positive integer `version`
- `enabled`
- deterministic `severity`
- normalized `confidence`
- `tags`
- optional `tactic`, `technique`, `subtechnique`, `references`, and `author`
- `RuleApplicability`
- an atomic `Condition` or `LogicalExpression`
- reserved `TemporalSpec`
- bounded metadata

Rule identity is stable across executions and replay and is unrelated to runtime event, process, source-record, or alert identifiers. The convention `TH-<DOMAIN>-<NUMBER>` is documented but not unnecessarily enforced.

## 6. DetectionResult contract

`app.models.DetectionResult` remains the single canonical runtime result object. It was extended—not replaced—with:

- `explanation`
- rule `version`
- structured evidence list
- `contributing_event_ids` for future multi-event results
- bounded `metadata`
- `to_dict()` / `from_dict()` serialization round-trip

It continues to include `rule_id`, primary `event_id`, UTC `created_at`, `severity`, `confidence`, `matched`, and `result_id`. This remains compatible with the existing `DecisionEngine` and `AlertManager` path.

## 7. Condition semantics

An atomic condition is `{field, operator, value}`. The contract vocabulary is:

- `equals`, `not_equals`
- `contains`, `starts_with`, `ends_with`, `regex`, `exists`
- `greater_than`, `greater_than_or_equal`
- `less_than`, `less_than_or_equal`
- `in`, `not_in`

Unsupported operators, malformed field references, invalid collection operands, and invalid logical trees are rejected deterministically. Conditions can reference canonical fields such as `process_name` and source-specific data such as `attributes["QueryName"]`.

## 8. Missing-field semantics

Each `Condition` declares a `MissingFieldPolicy`. The default is explicit `fail_closed`: an absent field is a non-match. It never silently becomes `false`, `0`, or an empty string. `exists` tests field presence and ignores its value. `fail_open` and `evaluate` are declared vocabulary for a future evaluator but are not implicitly applied.

## 9. Logical semantics

`LogicalExpression` represents structural composition without introducing an expression engine:

- `AND`: all children must match.
- `OR`: at least one child must match.
- `NOT`: exactly one child must not match.

The current phase validates and serializes this structure only. Rule execution for arbitrary contract conditions belongs to a subsequent phase.

## 10. Severity semantics

Detection severity uses the existing `Severity` enum and is deterministic per detection rule/implementation. The architecture preserves:

```text
source telemetry severity ≠ detection severity ≠ final alert severity
```

The `DecisionEngine` retains final-alert severity normalization. No Suricata, Zeek, or other source severity is implicitly mapped to Threat Hunter detection severity.

## 11. Confidence semantics

Rule and result confidence are validated in the inclusive range `[0.0, 1.0]`; values below zero or above one are rejected. Confidence is explicit, not generated by machine learning or probabilistic inference. Existing detector logic preserves its existing calculated confidence while the YAML rule definitions supply a validated declared confidence for metadata/configuration.

## 12. Evidence semantics

Evidence is a bounded list of mappings. Each entry requires:

- `field`
- `observed`
- `condition`

Optional values such as `threshold`, expected value, and an event reference may be included. The evidence model supports future multi-event detections via event identities rather than duplicating entire `NormalizedEvent` payloads. The DecisionEngine was updated to preserve structured evidence while adding its own bounded processing metadata.

## 13. Versioning semantics

`DetectionRule.version`, YAML rule `version`, detector `version`, and `DetectionResult.version` are positive integers. Bump the rule version when its conditions, severity, confidence, or declared temporal behavior changes; do not use this value as an execution-engine implementation version.

## 14. YAML / Sigma / YARA architectural decision

- **YAML:** A configuration/serialization representation only. `DetectionRule` is the semantic authority, and `rule_from_dict()` establishes a plain-mapping boundary that YAML, JSON, or programmatic callers can use.
- **Sigma:** Future interoperability target. No Sigma parser or import mechanism was implemented.
- **YARA:** Specialized future content matching for files, memory, binary artifacts, and malware classification. It is not made into the event-stream or correlation rule language; no YARA integration was implemented.

## 15. Tests added

`tests/test_detection_contract.py` adds 18 focused tests covering:

1. Valid rule construction.
2. Invalid rule identity.
3. Invalid name.
4. Invalid severity.
5. Confidence outside `[0.0, 1.0]`.
6. Invalid operator.
7. Explicit missing-field semantics.
8. AND composition.
9. OR composition.
10. NOT composition.
11. Disabled-rule semantics.
12. Versioning and metadata.
13. Applicability and reserved temporal intent.
14. Structured evidence and explanation.
15. DetectionResult serialization round-trip.
16. Rule factory validation and representation shape.

Existing decision-engine tests were adapted from unstructured evidence mappings to the new structured evidence list.

## 16. Test count before / after

- Baseline before Phase 4.1 changes: **407 passed**.
- Final after Phase 4.1 changes: **425 passed**.
- Newly added tests: **18**.
- Failures: **0**.
- Warnings: **0** from the test run.

## 17. Validation results

| Validation | Result |
|---|---|
| `.venv/bin/python -m compileall -q app tests main.py` | Passed |
| `.venv/bin/pytest -q` | Passed — 425 passed in 2.88s |
| `.venv/bin/python main.py validate-config` | Passed — canonical configuration valid |
| `.venv/bin/python main.py health` | Passed — overall status HEALTHY |
| `git diff --check` | Passed |

## 18. Backward compatibility assessment

Compatible.

- `DetectionManager`, `DecisionEngine`, `AlertDeduplicationEngine`, and `AlertManager` retain their roles.
- Existing detector class implementations are retained; they now provide structured evidence/explanation and preserve rule version.
- Existing rule YAML remains loadable; adding `version: 1` is backward-compatible.
- Existing `DetectionResult` positional/keyword use remains valid because all added fields have defaults.
- DecisionEngine now handles structured evidence without altering alert ownership or deduplication behavior.
- The full existing test suite passed.

## 19. Remaining technical debt

Deferred intentionally to future phases:

- Execution/evaluation of generic `DetectionRule` condition trees.
- Temporal window, count, aggregation, grouping, sequence, and correlation state execution.
- Network direction derivation from deployment context and canonical endpoint fields.
- Programmatic/Sigma import adapters beyond the mapping factory.
- YARA content-matching integration.
- A formal result-to-alert explanation renderer.
- Migration of all current detector formulas to declarative `DetectionRule` conditions (current detectors remain valid implementation-specific rules).

No unresolved Phase 4.1 blockers remain.

## 20. Final acceptance verdict

All Phase 4.1 acceptance criteria are met.

**PHASE 4.1 STATUS: READY FOR ACCEPTANCE**

## Related Documents

- [[Architecture]]
