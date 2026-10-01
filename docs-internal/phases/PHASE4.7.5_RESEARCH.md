# PHASE 4.7.5 — RESEARCH & ARCHITECTURE AUDIT

## 1. Executive Summary

This phase is warranted but should remain intentionally small. The current codebase already contains a stable alert boundary, a deterministic severity model, and a bounded deduplication layer; it does not yet contain a lifecycle model, filtering contract, or deterministic analyst ordering policy.

The current architecture is:

- `Alert` is an immutable dataclass in `app/models/alert.py`
- `Severity` is an ordered `IntEnum` in `app/constants/severity.py`
- `AlertPriority` is a derived operational ordering signal in `app/constants/priority.py`
- `DecisionEngine.process_detection_result()` synthesizes `Alert` instances in `app/decision_engine/decision_engine.py`
- `AlertDeduplicationEngine` fingerprints alerts in `app/deduplication/*` and suppresses duplicates based on identity, not lifecycle state
- providers in `app/alerting/*` render alerts but do not filter or sort them

The smallest safe design is to keep lifecycle state on `Alert` as a small enum (`OPEN`, `ACKNOWLEDGED`, `CLOSED`), preserve severity and priority as independent operational attributes, and implement filtering and sorting as pure, upstream functions that return new alert lists rather than mutating existing alerts. This avoids a database, avoids changing deduplication identity, and remains consistent with the project’s “simple → explicit → testable → bounded” philosophy.

## 2. Current Architecture Audit

### 2.1 Alert model

The current `Alert` model in `app/models/alert.py` is immutable (`@dataclass(frozen=True, slots=True)`) and already carries a rich context set:

- `title`, `description`, `severity`, `source`
- `alert_id`, `created_at`
- `tags`, `metadata`
- `schema_version`
- `assessment_id`, `detector_confidence`, `contextual_confidence`
- `contextual_explanation`, `supporting_evidence`, `contradictory_evidence`
- `investigation_pivots`, `entity_context`
- `priority`

Important details:

- `severity` is a `Severity` enum (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`)
- `priority` is explicitly defined as an operational ordering signal derived from severity, not a risk or confidence score
- `Alert.to_dict()` and `Alert.from_dict()` serialize and deserialize the full structure, including `priority`
- `schema_version` defaults to `2` and is validated as positive
- the object is intentionally immutable; the dataclass is frozen and values are tuples/dicts at construction time

There is currently no lifecycle-related field such as `lifecycle_state` or `status`.

### 2.2 Severity and priority semantics

The severity model is in `app/constants/severity.py`:

- `Severity` is an `IntEnum`
- order is `INFO < LOW < MEDIUM < HIGH < CRITICAL`

The priority model is in `app/constants/priority.py`:

- `AlertPriority` is a `str, Enum`
- order is `LOW < MEDIUM < HIGH < CRITICAL`

The purpose is explicitly documented in the priority module: priority is downstream of severity and not a confidence score. The actual assertion in `DecisionEngine` confirms the same idea:

- `priority = determine_alert_priority(normalized_severity)`
- `determine_alert_priority()` maps severity to priority without contextual scoring

This gives the codebase a clear separation:

- severity = risk or impact classification
- priority = operational triage ordering
- confidence = evidence quality or fused suspicion

### 2.3 DecisionEngine flow

The alert creation path is defined in `app/decision_engine/decision_engine.py`:

1. `process_detection_result(detection_result, assessment=None)` checks `matched`
2. If an assessment is supplied, `normalized_severity = assessment.severity`; otherwise a legacy detector-only normalization occurs
3. Evidence is enriched
4. Assessment metadata is copied to alert fields if present
5. `priority = determine_alert_priority(normalized_severity)`
6. `Alert(...)` is constructed
7. A deduplication check happens via `self._deduplication.process(alert)`
8. If not suppressed, the alert is returned and added to correlation groups

Critical findings:

- severity is decided in the DecisionEngine, not by providers
- priority is decided there as a direct function of severity
- deduplication happens after alert creation and uses a separate fingerprint engine
- there is no lifecycle state, no filtering, and no sorting at this layer
- the DecisionEngine currently owns the “synthesis” boundary before providers render or emit

### 2.4 Alert deduplication and fingerprinting

The deduplication logic is in `app/deduplication/fingerprint.py` and `app/deduplication/engine.py`.

The fingerprint config is:

- `identity_fields = ("detector", "source", "src_ip", "dst_ip", "dst_port", "username")`
- version `1`

The fingerprint compute uses selected metadata/evidence fields only. It does not include:

- lifetime state
- severity
- priority
- confidence
- assessment_id
- lifecycle transition history

The deduplication engine suppresses duplicate alerts by fingerprint and cooldown, not by state mutation. It also preserves a `DeduplicationState` with `occurrence_count`, `first_seen`, `last_seen`, and `alert_id` to support deduplicated alert counts.

This is important: the codebase already explicitly treats severity, priority, and contextual confidence as non-identity. That strongly supports the same rule for lifecycle state.

### 2.5 Alert providers

The provider layer includes:

- `app/alerting/console_provider.py`
- `app/alerting/json_provider.py`
- `app/interfaces/alert_provider.py`
- `app/alerting/alert_manager.py`

The observed behavior is:

- providers are primarily rendering or persistence layers
- `ConsoleAlertProvider.send(alert)` prints severity, title, source, priority, conf, evidence, etc.
- `JsonAlertProvider.send(alert)` serializes `alert.to_dict()`
- `AlertManager.send_alert(alert)` dispatches to all providers but does not implement business filtering or sorting

This means filtering/sorting are not “provider responsibilities” in the current codebase. Providers simply render what they are given.

### 2.6 Replay/live parity

The replay path in `app/replay/replay_engine.py` follows the same assessment → decision path as live processing:

- parse event
- temporal observation if enabled
- feature extraction and detection
- context evaluation via intelligence service
- `decision_engine.process_detection_result(result, assessment=assessment)`

This matters because the operational alert lifecycle/filtering contract must be aligned between live and replayed alerts. A lifecycle state on `Alert` should participate in the same data contract in both paths; it should not be a one-off live-only feature.

## 3. Existing Lifecycle/Filtering Capabilities

The current code has no implemented lifecycle concept.

Specifically:

- `Alert` has no `lifecycle_state` or `status` field
- no transition validator exists
- no `filter_alerts()` function exists in alerting or decision code
- no `sort_alerts()` function exists in alerting or decision code
- no provider-specific filtering exists for severity threshold, priority threshold, lifecycle state, or host filters
- no alert queue abstraction is used for analyst workflow; `AlertManager` sends immediately to providers

The operational layer is currently “generate → deduplicate → dispatch.” There is no analyst workflow layer beyond direct provider send.

## 4. Industry Research

The common mature pattern is that alert severity and alert lifecycle are intentionally separated:

- Severity reflects impact, threat level, or data sensitivity; it is usually a static classification
- Priority reflects operational triage urgency and is often derived from severity plus context
- Lifecycle reflects workflow state (Open, Acknowledged, Closed) and is independent from risk or confidence

Mature SOC tooling generally does the following:

- maintain a small state machine for lifecycle admission
- allow filtering by severity, priority, rule ID, host, source, and lifecycle state
- apply sorting deterministically during analyst triage
- preserve alert identity across status changes so a lifecycle transition does not create a new incident or alert row

In other words, the industry pattern supports a minimal state machine plus deterministic operational views rather than a fully fledged case-management system.

## 5. Architectural Questions + Answers

1. Should lifecycle state be part of `Alert`, or a separate object?
   - Recommendation: part of `Alert`.
   - Reason: `Alert` is already the single immutable domain object propagated through creation and provider rendering; adding a small `lifecycle_state` field is the smallest and least disruptive change.

2. What should the initial lifecycle state be?
   - Recommendation: `OPEN`.
   - Reason: an alert that is newly created and not yet triaged is operationally open; this aligns with background detection and provider rendering.

3. Which transitions are valid?
   - Recommendation: `OPEN -> ACKNOWLEDGED`, `OPEN -> CLOSED`, `ACKNOWLEDGED -> CLOSED`.
   - Keep `CLOSED -> OPEN` and `ACKNOWLEDGED -> OPEN` invalid unless a future requirement explicitly demands reopening.

4. Should invalid transitions raise errors or be ignored?
   - Recommendation: raise an error in the transition helper; do not silently ignore invalid state changes.
   - Reason: invalid workflow transitions are a logic bug and should fail fast in deterministic code.

5. Should lifecycle state affect deduplication identity?
   - Recommendation: no.
   - Reason: the current deduplication design already excludes severity, priority, and confidence; lifecycle must not alter alert identity.

6. Should lifecycle state affect severity?
   - Recommendation: no.
   - Reason: severity is a threat-impact property, not workflow state.

7. Should lifecycle state affect priority?
   - Recommendation: no.
   - Reason: priority is a triage signal derived from severity and maybe operational policies; it is not the same as lifecycle state.

8. Should filtering modify the alert itself?
   - Recommendation: no.
   - Reason: filtering should be an immutable selection operation on collections of alerts.

9. Where should filtering live?
   - Recommendation: in an operational layer between `Alert` synthesis and provider delivery.
   - It should not live inside the provider because providers should remain pure renderers.

10. Where should deterministic sorting live?
   - Recommendation: in the same operational layer as filtering, as a pure function that returns a sorted list.

11. Should providers perform filtering/sorting?
   - Recommendation: no.
   - Reason: provider-layer filtering would create inconsistent behavior and bypass the shared operational contract.

12. How can we preserve backward compatibility with existing serialized alerts?
   - Recommendation: treat missing lifecycle as `OPEN` during deserialization/defaulting.
   - Keep the field optional to avoid breaking old JSON fixtures and replay outputs.

13. How can we avoid introducing a database?
   - Recommendation: keep all alert lifecycle state in memory within the operational layer or on the `Alert` object itself.
   - No database-backed workflow is needed for this phase.

14. How can we keep the implementation bounded and deterministic?
   - Recommendation: use a small enum, a transition helper, and pure list functions.
   - No queue framework, event bus, or persistent workflow engine is required.

15. Can the entire feature be implemented with pure functions plus a small immutable state model?
   - Recommendation: yes.
   - The lifecycle state machine, filtering predicates, and sorting key functions can all be pure and deterministic.

16. Does this phase actually need all of the proposed functionality?
   - Recommendation: no.
   - A minimal scope is lifecycle state + validation + filter/sort + default serialization semantics.
   - Defer case management, analyst assignment, asset criticality, integration workflows, and database-backed state.

## 6. Build / Extend / Reuse / Defer Matrix

| Capability | Decision | Reason |
| --- | --- | --- |
| Alert lifecycle state | Build | Small, necessary operational contract |
| Lifecycle transition validation | Build | Prevents hidden workflow bugs |
| Priority filtering | Build | Direct analyst triage usefulness |
| Severity filtering | Build | Common operational filter |
| Rule filtering | Build | Useful for focused triage |
| Host/source filtering | Build | Essential for investigation workflows |
| Lifecycle filtering | Build | Needed for open vs acknowledged vs closed views |
| Deterministic alert sorting | Build | Analyst usability without ML complexity |
| Alert queues | Defer | Not required; in-memory list is enough for this phase |
| Persistent alert storage | Defer | No DB requirement demonstrated |
| Case management | Defer | Not needed for minimal lifecycle support |
| Asset criticality | Defer | Not part of current architecture |
| Entity risk scoring | Defer | Different from alert lifecycle and workflow |
| Analyst assignment | Defer | Workflow management beyond scope |
| Notification systems | Defer | Separate concern from alert lifecycle |
| Database-backed workflow | Defer | Unnecessary complexity |

## 7. Recommended Minimal Architecture

The preferred architecture remains compatible with the existing pipeline:

DetectionResult
      ↓
ContextualAssessment
      ↓
DecisionEngine
      ↓
Alert
      ↓
Operational Alert Handling
      ↓
Provider

Recommended internal shape:

Alert
 ↓
AlertLifecycleState
 ↓
filter_alerts()
 ↓
sort_alerts()
 ↓
Provider

This is simpler than introducing a new workflow object or a full case system. The lifecycle state is a property of the alert and is only translated into operational views by filtering and sorting.

## 8. Lifecycle Contract

A minimal lifecycle enum is sufficient:

- `OPEN`
- `ACKNOWLEDGED`
- `CLOSED`

Recommended state machine:

- `OPEN -> ACKNOWLEDGED`
- `OPEN -> CLOSED`
- `ACKNOWLEDGED -> CLOSED`

Explicitly rejected for this phase:

- `ASSIGNED`
- `ESCALATED`
- `IN_PROGRESS`
- `MUTED`
- `RESOLVED`
- `ARCHIVED`
- `SUPPRESSED`

Reason: these are workflow or case-management concepts, not minimal alert triage states. They add complexity without clear evidence of a present requirement.

Lifecycle semantics should be deterministic and explicit:

- `OPEN` = newly created, not yet acknowledged or closed
- `ACKNOWLEDGED` = reviewed by an analyst, still actionable
- `CLOSED` = resolved, cleared, or no longer actionable

The transition function should enforce the valid transitions and raise an exception on invalid changes.

## 9. Filtering Contract

The operational filtering API should be a pure function, conceptually similar to:

```python
filter_alerts(
    alerts,
    min_priority=None,
    min_severity=None,
    rule_id=None,
    host=None,
    lifecycle_state=None,
)
```

Recommended rules:

- The function returns a new list and does not mutate input alerts
- Multiple filters use logical AND semantics
- Missing contextual fields are treated as non-matching rather than as errors
- Legacy alerts without a lifecycle field default to `OPEN`
- `host` matching should check `entity_context` first, then metadata dictionaries, then evidence fields
- `rule_id` can match `source`, `metadata["rule_id"]`, or a normalized alert source
- a `None` filter means “no restriction”

This is intentionally small and composable; it is not a general-purpose query language.

## 10. Sorting Contract

The sorting policy should be deterministic and small.

Recommended order:

1. `priority` descending
2. `severity` descending
3. `contextual_confidence` descending, defaulting to `0.0` when absent
4. `created_at` descending (newest first)
5. `alert_id` ascending (final deterministic tie-breaker)

This yields a triage order that surfaces the most urgent and most confident findings first, while keeping the sequence stable and reproducible.

Design notes:

- priority/severity are not redundant in the final presentation because they serve different purposes: risk versus workflow ordering
- `contextual_confidence` should be optional and default to `0.0` for legacy alerts
- the final alert ID tie-breaker prevents nondeterministic ordering across repeated runs
- sorting should be pure and should never mutate the alert or its identity

## 11. Deduplication Invariants

This is a critical constraint and should be explicitly preserved:

- Lifecycle state must not affect fingerprint identity
- Priority must not affect fingerprint identity
- Severity must not affect fingerprint identity
- Contextual confidence must not affect fingerprint identity
- Assessment ID must not affect fingerprint identity
- Filtering and sorting must never mutate identity

The rule should remain:

`alert identity = entity + detector + rule + source attribution (within bounded fingerprint config)`

Therefore:

- `OPEN -> ACKNOWLEDGED -> CLOSED` must not create a new fingerprint
- `filter_alerts(...)` must not create a new fingerprint
- `sort_alerts(...)` must not create a new fingerprint
- severity or priority changes after creation must not create a new fingerprint unless the alert is intentionally re-created as a new alert object in a new pipeline stage

This is a strong invariant that prevents lifecycle workflows from accidentally re-creating alerts.

## 12. Backward Compatibility

The current serialized alert contract is stable and widely used in tests and providers. The minimal compatibility strategy is:

- keep `Alert` field additions optional
- if `lifecycle_state` is missing in JSON, treat it as `OPEN`
- preserve existing `priority`, `severity`, `metadata`, and `entity_context` serialization
- keep `schema_version` at `2` unless an actual breaking schema change is required

This means old alert JSON remains readable; no replay fixtures should need to change for the minimal feature if defaulting is implemented.

The strongest compatibility path is:

- `Alert.from_dict()` accepts missing `lifecycle_state`
- `Alert.to_dict()` includes `lifecycle_state` when present, or omits it for legacy compatibility if a strict serializer is required
- provider rendering remains backward compatible because provider output does not need to change for existing alerts

The design should avoid requiring a migration unless a future schema version is explicitly needed.

## 13. Performance / Bounding

This design remains bounded by construction:

- no database
- no message broker
- no distributed queue
- no event-sourcing framework
- no background worker requirement
- no persistent alert workflow system

The bounded operational layer can be implemented with pure list operations:

- filtering: `O(n)`
- sorting: `O(n log n)`
- lifecycle transition validation: `O(1)`

This is well within the codebase’s operating philosophy and avoids large infrastructure costs.

## 14. Testing Strategy

The next implementation should be guided by focused tests, not broad end-to-end changes.

### Lifecycle

- default state is `OPEN`
- valid transitions pass
- invalid transitions raise `ValueError`
- serialization includes lifecycle state when present
- missing lifecycle defaults to `OPEN`
- immutability is preserved

### Filtering

- each supported filter works independently
- multiple filters use AND semantics
- empty result returns an empty list
- lifecycle filtering works for `OPEN`, `ACKNOWLEDGED`, `CLOSED`
- missing contextual fields do not crash
- filter operations do not mutate the source alert list or the alert objects

### Sorting

- priority ordering is highest first
- severity ordering is highest first
- confidence ordering is highest first when present
- timestamp ordering is deterministic
- final tie-breaker is stable and deterministic
- repeated sorting gives the same result

### Deduplication

- lifecycle changes do not affect fingerprint
- priority changes do not affect fingerprint
- severity changes do not affect fingerprint
- filtering and sorting do not affect fingerprint
- `Alert` identity is stable across workflow state transitions

### Replay/live parity

- same alert contract in replay and live processing whenever identical alert objects are constructed
- same default lifecycle semantics in both paths

## 15. Risks + Mitigations

### Risk: lifecycle state accidentally changes deduplication identity
Mitigation: explicitly exclude lifecycle from fingerprint config and add tests asserting the same fingerprint across state transitions.

### Risk: provider inconsistency
Mitigation: keep providers dumb; filtering and sorting occur before dispatch.

### Risk: legacy alerts break due to missing lifecycle state
Mitigation: handle missing or null lifecycle as `OPEN` in both `Alert.from_dict()` and any operational helper.

### Risk: filtering or sorting mutates original data
Mitigation: pure functions returning new lists and leaving original alerts untouched.

### Risk: scope creep into case management
Mitigation: keep the contract limited to `OPEN`, `ACKNOWLEDGED`, `CLOSED` and reject additional workflow concepts unless the product requirement is explicit.

## 16. Explicit Non-Goals

This phase should not include:

- database-backed alert workflow
- case management
- analyst assignment
- asset criticality or business impact modeling
- notification integrations
- ML ranking
- external threat intelligence
- UI or REST API work
- distributed alert queues or brokers
- event-sourcing frameworks

These may become valid later phases, but they are not necessary for this bounded operational improvement.

## 17. Implementation Plan

The next implementation sub-phase should be the smallest set of changes that respects the above invariants:

1. Add `AlertLifecycleState` enum with `OPEN`, `ACKNOWLEDGED`, `CLOSED`
2. Add optional `lifecycle_state` field to `Alert` with default `OPEN`
3. Add pure transition validator: `transition_lifecycle(current, next_state)`
4. Add pure `filter_alerts()` function for the supported filters
5. Add pure `sort_alerts()` function with a deterministic key order
6. Keep deduplication fingerprint logic unchanged
7. Keep providers focused on rendering, not filtering/sorting
8. Add focused pytest coverage for lifecycle, filtering, sorting, deduplication invariants, and backward compatibility

This should be treated as a clean operational layer rather than a full alert portal.

## 18. Acceptance Criteria

Phase 4.7.5 is acceptable if all of the following are true:

- lifecycle state is represented as a small enum on `Alert`
- valid lifecycle transitions are explicit and deterministic
- invalid transitions raise errors, never silently pass
- filtering and sorting are pure, immutable operations
- deduplication identity remains independent of lifecycle/priority/severity/confidence
- old alerts without a lifecycle state are handled as `OPEN`
- providers remain render-only components
- no database or operational infrastructure is introduced
- tests cover lifecycle behavior, filtering, sorting, deduplication invariants, and backward compatibility

## 19. Final Recommendation

The minimal architecture that best fits the repository is:

- keep `Alert` as the single immutable alert domain object
- add a minimal lifecycle field on `Alert`
- validate transitions with strict rules
- keep deduplication independent of lifecycle state
- perform filtering and sorting in a pure operational layer before provider dispatch
- do not introduce a database or workflow engine for this phase

This design is consistent with the codebase, respects the existing severity and priority model, preserves replay/live parity, and remains bounded enough to be implemented in a small, testable sub-phase without overengineering the product.

This is the correct scope for the next implementation step: a small operational alert workflow layer, not a full SOC platform.

## Related Documents

- [[Architecture]]
- [[PHASE4.7.5A_REPORT]]
- [[PHASE4.7.5C_REPORT]]
- [[PHASE4.7.5B_REPORT]]
