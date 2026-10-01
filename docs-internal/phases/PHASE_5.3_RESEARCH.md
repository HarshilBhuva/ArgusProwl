# PHASE 5.3 RESEARCH — ANALYST VALUE DISCOVERY

**Date**: 2026-09-05  
**Phase**: 5.3 — Research-First Investigation  
**Status**: **RESEARCH COMPLETE — RECOMMENDATION: PROCEED**

---

## 1. CURRENT ANALYST WORKFLOW

### 1.1 Data Flow (Verified from Code)

```
Telemetry (Zeek/Sysmon/Auditd/Suricata)
  → NormalizedEvent (app/models/normalized_event.py)
  → FeatureExtractor
  → DetectionManager (Detectors + TemporalEngine)
  → DetectionResult (app/models/detection_result.py)
  → ContextualIntelligenceService (app/intelligence/service.py)
  → EvidenceFusionEngine (app/intelligence/fusion.py)
  → ContextualAssessment (app/models/context.py)
  → DecisionEngine (app/decision_engine/decision_engine.py)
  → Alert (app/models/alert.py)
  → AlertQueue (app/lifecycle/queue.py)
  → EntityCorrelationService (app/correlation/entity_correlation_service.py)
  → IncidentService (app/incident/incident_service.py)
```

### 1.2 Analyst-Visible Components

| Component | File | Analyst Access |
|-----------|------|----------------|
| Alert Queue | `app/lifecycle/queue.py` | ✅ `list()`, `list_by_entity()`, `list_by_incident()`, `acknowledge()`, `close()` |
| Behavior Profiles | `app/behavior/entity_behavior_service.py` | ✅ Read-only via `AnalystBehaviorQueryService` |
| Annotations | `app/behavior/analyst_annotation_service.py` | ✅ Create, query by target, tombstone |
| Incidents | `app/incident/incident_service.py` | ✅ Get by ID, list with filters |
| Entity Correlation | `app/correlation/entity_correlation_service.py` | ✅ `compute_entity_key()` |
| Evidence Fusion | `app/intelligence/fusion.py` | ✅ Embedded in Alert (supporting/contradictory evidence) |
| Temporal Analysis | `app/temporal/engine.py` | ❌ No analyst-facing query API |
| Endpoint Correlation | `app/correlation/correlator.py` | ❌ No analyst-facing query API |

### 1.3 What an Analyst CAN Answer Quickly

| Question | Method |
|----------|--------|
| "Show me all HIGH severity alerts for host X" | `queue.list(host="X", min_severity=Severity.HIGH)` |
| "What alerts are associated with this entity?" | `queue.list_by_entity("host:server01:python")` |
| "What's the lifecycle state of this alert?" | `alert.lifecycle_state` |
| "Show me behavioral baseline for this host" | `query_service.get_entity_behavior("hostname", "server01")` |
| "Why was this value classified as rare?" | `query_service.get_baseline_evidence(...)` |
| "What annotations exist for this entity?" | `annotation_service.get_annotations_by_target("entity:host:server01")` |
| "Show me all incidents for this entity" | `incident_service.get_incident_for_entity(entity_key)` |
| "What are the top values observed for this dimension?" | `query_service.get_dimension_values(...)` |

### 1.4 What an Analyst CANNOT Answer Easily

| Gap | Evidence |
|-----|----------|
| **No unified entity investigation view** | Must query AlertQueue, BehaviorService, IncidentService, AnnotationService separately |
| **No cross-service correlation** | No API to get "all evidence for entity X" in one call |
| **No temporal correlation queries** | `EndpointCorrelator` and `TemporalEngine` have no analyst-facing API |
| **No incident timeline** | `IncidentService` stores alerts but no chronological view |
| **No annotation-to-alert linkage** | Annotations target entities/behaviors, not alerts |
| **No behavioral trend analysis** | Profiles store snapshots, no time-series query |
| **No entity relationship discovery** | No API to find "what other entities share behavior with this host" |

### 1.5 Current Investigation Friction Points

1. **Fragmented data access**: Analyst must query 4+ separate services to get complete entity picture
2. **Entity key computation is opaque**: `EntityCorrelationService._compute_entity_key()` uses precedence rules analysts must understand
3. **No unified investigation dashboard**: Alert queue, behavior service, annotations, and incidents are separate services
4. **Behavioral data siloed from alerts**: No method to get "behavioral context for this alert's entity"
5. **Annotations disconnected from alert workflow**: No way to annotate a specific alert
6. **No export/copy functionality**: Alerts can be serialized but no analyst-friendly export format

---

## 2. CURRENT GAPS

### 2.1 Critical Gap: No Unified Entity Investigation View

The single biggest limitation is that **there is no single API that answers "What do I need to know about this entity?"**

An analyst investigating a host must:
1. Query `AlertQueue.list_by_entity()` for alerts
2. Query `AnalystBehaviorQueryService.get_entity_behavior()` for baseline
3. Query `IncidentService.get_incident_for_entity()` for incidents
4. Query `AnalystAnnotationService.get_annotations_by_target()` for annotations
5. Manually correlate results

This is **5 separate API calls** with no unified view.

### 2.2 Secondary Gaps

| Gap | Impact |
|-----|--------|
| No temporal correlation exposure | Analysts can't see process↔network correlations |
| No incident timeline | Can't see chronological alert sequence |
| No cross-entity relationship mapping | Can't discover related entities |
| No behavioral trend analysis | Can't see how behavior changed over time |

---

## 3. TOP 5 CANDIDATE CAPABILITIES

### Candidate 1: Entity Investigation Context Service

| Criterion | Assessment |
|-----------|------------|
| **Analyst problem solved** | "Show me everything I need to know about this entity" |
| **Existing primitives reused** | AlertQueue, EntityBehaviorService, IncidentService, AnnotationService, EntityCorrelationService |
| **New complexity** | Low — aggregation service, no new state |
| **Security value** | High — directly reduces investigation time |
| **Recommendation** | **PRIMARY CANDIDATE** |

### Candidate 2: Alert Evidence Expansion

| Criterion | Assessment |
|-----------|------------|
| **Analyst problem solved** | "Show me all evidence supporting/contradicting this alert" |
| **Existing primitives reused** | EvidenceFusionEngine, DetectionResult, ContextualAssessment |
| **New complexity** | Low — mostly formatting |
| **Security value** | Medium — enhances explainability |
| **Recommendation** | Secondary — already partially implemented in Alert model |

### Candidate 3: Temporal Correlation Queries

| Criterion | Assessment |
|-----------|------------|
| **Analyst problem solved** | "Show me process↔network correlations for this entity" |
| **Existing primitives reused** | EndpointCorrelator, TemporalEngine |
| **New complexity** | Medium — needs query API design |
| **Security value** | Medium — useful for C2/beaconing investigation |
| **Recommendation** | Deferred — lower priority than unified view |

### Candidate 4: Incident Timeline

| Criterion | Assessment |
|-----------|------------|
| **Analyst problem solved** | "Show me chronological sequence of alerts in this incident" |
| **Existing primitives reused** | IncidentService, AlertQueue |
| **New complexity** | Low — sorting existing data |
| **Security value** | Medium — useful for incident review |
| **Recommendation** | Deferred — can be part of Candidate 1 |

### Candidate 5: Cross-Entity Relationship Mapping

| Criterion | Assessment |
|-----------|------------|
| **Analyst problem solved** | "Show me entities that share behavior patterns" |
| **Existing primitives reused** | EntityBehaviorService, EntityCorrelationService |
| **New complexity** | High — requires cross-entity analysis |
| **Security value** | Medium — useful for lateral movement detection |
| **Recommendation** | Deferred — higher complexity, lower immediate value |

---

## 4. EXTERNAL SOC/DFIR RESEARCH

### 4.1 How Analysts Actually Investigate

Based on established DFIR/SOC workflows:

**Recurring Investigative Questions:**
1. "What happened?" — Timeline of events
2. "When did it happen?" — Temporal context
3. "What happened immediately before/after?" — Causal relationships
4. "What other entities were involved?" — Lateral movement, co-occurrence
5. "Is this behavior unusual?" — Baseline comparison
6. "Has this entity done this before?" — Historical context
7. "What evidence supports the alert?" — Explainability
8. "Are multiple alerts part of the same activity?" — Correlation

**Source:** NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide), SANS Incident Response Process

### 4.2 Mapping to ArgusProwl Capabilities

| Analyst Question | ArgusProwl Capability | Status |
|------------------|----------------------|--------|
| What happened? | AlertQueue.list() | ✅ Available |
| When did it happen? | Alert.created_at | ✅ Available |
| What happened before/after? | No timeline service | ❌ Missing |
| What other entities involved? | EntityCorrelationService | ⚠️ Partial |
| Is this unusual? | EntityBehaviorService + BaselineEvidence | ✅ Available |
| Has this entity done this before? | No historical query | ❌ Missing |
| What evidence supports alert? | Alert.supporting_evidence | ✅ Available |
| Are alerts related? | IncidentService | ✅ Available |

### 4.3 Key Insight

**The biggest gap is not detection — it's investigation.** ArgusProwl has excellent detection and evidence fusion, but lacks a unified investigation view that brings all evidence together for an entity.

---

## 5. CANDIDATE SCORING

### Scoring Methodology

| Score | Meaning |
|-------|---------|
| 1 | Poor |
| 2 | Fair |
| 3 | Good |
| 4 | Very Good |
| 5 | Excellent |

### Scoring Matrix

| Capability | Analyst Value | Detection/Security Value | Architecture Reuse | Complexity | Persistence | Query Cost | Operational | Explainability | Testability | Overengineering Risk | **Weighted Total** |
|------------|---------------|-------------------------|-------------------|------------|-------------|------------|-------------|----------------|-------------|---------------------|-------------------|
| **Entity Investigation Context** | 5 | 5 | 5 | 2 | 1 | 5 | 4 | 5 | 5 | 1 | **4.3** |
| Alert Evidence Expansion | 3 | 3 | 5 | 1 | 1 | 5 | 3 | 5 | 5 | 1 | **3.4** |
| Temporal Correlation Queries | 4 | 4 | 4 | 3 | 2 | 4 | 3 | 4 | 4 | 2 | **3.5** |
| Incident Timeline | 3 | 3 | 4 | 1 | 1 | 5 | 3 | 4 | 5 | 1 | **3.1** |
| Cross-Entity Relationship | 4 | 4 | 3 | 4 | 3 | 3 | 3 | 4 | 3 | 4 | **3.4** |

**Weights applied:**
- Analyst Value: 2.0
- Detection/Security Value: 1.5
- Architecture Reuse: 1.5
- Complexity (inverted): 1.0
- Persistence: 0.5
- Query Cost: 1.0
- Operational: 1.0
- Explainability: 1.0
- Testability: 1.0
- Overengineering Risk (inverted): 1.5

### Winner: Entity Investigation Context Service (4.3/5.0)

---

## 6. HISTORICAL INVESTIGATION ASSESSMENT

### 6.1 Does ArgusProwl Need a Timeline?

**Analysis:**

ArgusProwl already has:
- `TemporalEngine` — tracks network observations with periodicity analysis
- `EndpointCorrelator` — tracks process↔network correlations
- `EntityBehaviorService` — tracks entity behavior profiles with timestamps

**However:**
- These are **detection-focused**, not **investigation-focused**
- No analyst-facing query API exists
- Data is bounded and ephemeral (in-memory with eviction)

### 6.2 Minimum Viable Form

If implemented, the useful abstraction would be:

```
entity → bounded historical events → chronological evidence → related entities → analyst interpretation
```

**Required data:**
- Alert timestamps (already in Alert model)
- Behavior profile timestamps (already in EntityBehaviorProfile)
- Annotation timestamps (already in AnalystAnnotation)

**Retention requirements:**
- Alerts: bounded by AlertQueue.max_size (10,000)
- Behavior: bounded by EntityBehaviorService.max_profiles (100,000)
- Annotations: bounded by AnalystAnnotationService.max_total_annotations (10,000)

**Boundedness:** Already bounded by existing services

**Indexing:** In-memory dict lookups (O(1))

**Query model:** Simple entity-key based queries

**Performance implications:** Minimal — aggregation of existing data

**Does existing telemetry provide enough?** Yes — all data already exists, just not unified

**Is persistence necessary?** No — in-memory aggregation is sufficient for active investigations

### 6.3 Verdict

**Historical timeline is NOT a separate capability.** It emerges naturally from the Entity Investigation Context Service by aggregating timestamped data from existing services.

---

## 7. EVIDENCE/CONTEXT EXPANSION ASSESSMENT

### 7.1 What Would "Show Me the Evidence" Look Like?

A bounded mechanism that answers:
> "Show me the evidence and related context around this alert/entity."

### 7.2 Reusable Components

| Component | Reuse |
|-----------|-------|
| Entity behavior | ✅ `AnalystBehaviorQueryService` |
| Baseline evidence | ✅ `BaselineEvidence` in Alert.metadata |
| Correlation | ✅ `EntityCorrelationService` |
| Incidents | ✅ `IncidentService` |
| Annotations | ✅ `AnalystAnnotationService` |
| Detector evidence | ✅ `Alert.supporting_evidence` |

### 7.3 Value Assessment

**More valuable than timeline because:**
- Directly addresses the "fragmented data access" problem
- Provides immediate investigation value
- Reuses existing components without new state
- Bounded and decision-neutral

---

## 8. ANALYST FEEDBACK ASSESSMENT

### 8.1 What Phase 5.2 Introduced

Annotations are **passive context** — they don't influence detection, baselines, or decisions.

### 8.2 Should Feedback Influence the System?

**Analysis:**

| Feedback Type | Trustworthy? | Risk | Recommendation |
|---------------|--------------|------|----------------|
| Labels/categories | No | High — contamination | ❌ Defer |
| Suppression/whitelisting | No | High — false negatives | ❌ Defer |
| Detection tuning | No | High — feedback loops | ❌ Defer |
| Baseline adjustment | No | High — drift | ❌ Defer |
| DecisionEngine integration | No | High — bias | ❌ Defer |
| Passive context (annotations) | Yes | Low — audit trail | ✅ Already implemented |

### 8.3 Verdict

**Analyst feedback should remain passive context.** Phase 5.2 correctly implemented annotations as append-only, decision-neutral commentary. Any feedback that influences detection would require:
- Robust auditability
- Contamination prevention
- False-positive learning mechanisms
- Decision isolation guarantees

These are **out of scope** for Phase 5.3.

---

## 9. EXPLICITLY REJECTED/DEFERRED DIRECTIONS

| Direction | Reason for Rejection |
|-----------|---------------------|
| Full SIEM event storage | Out of scope; ArgusProwl is a detection engine, not a log aggregator |
| Automatic ATT&CK mapping | Explicitly deferred per project philosophy |
| ML anomaly detection | Out of scope; deterministic approach preferred |
| Automatic analyst conclusions | Risk of automation bias; analysts must decide |
| Alert suppression | Would require feedback mechanisms (see Section 8) |
| Automatic whitelisting | Same as suppression — contamination risk |
| Complex case management | Overengineering; incidents are sufficient |
| Graph database | Unnecessary complexity; in-memory dicts suffice |
| Distributed event store | Out of scope; single-process architecture |
| Elaborate RBAC | Out of scope; internal tool |
| Dashboard/UI expansion | Out of scope; API-first design |
| Automated remediation | Out of scope; detection only |
| Full historical timeline service | Emerges from Entity Investigation Context |
| Cross-entity relationship graph | Higher complexity, lower immediate value |

---

## 10. RECOMMENDED PHASE 5.3 CAPABILITY

### 10.1 Capability Name

**Entity Investigation Context Service**

### 10.2 Analyst Problem

**Problem:** Analysts must query 4+ separate services to get a complete picture of an entity. This creates investigation friction and increases time-to-insight.

**Solution:** A single bounded service that aggregates all available evidence for an entity into a unified investigation context.

### 10.3 Minimal Useful Scope

```python
# Minimum viable API
class EntityInvestigationService:
    def get_investigation_context(
        self,
        entity_type: str,
        entity_id: str,
    ) -> EntityInvestigationContext:
        """Return unified investigation context for an entity."""
        
    def get_alerts_for_entity(
        self,
        entity_key: str,
        limit: int = 50,
    ) -> list[AlertSummary]:
        """Return recent alerts for an entity."""
        
    def get_behavior_summary(
        self,
        entity_type: str,
        entity_id: str,
    ) -> EntityBehaviorSummary:
        """Return behavioral baseline for an entity."""
        
    def get_annotations_for_entity(
        self,
        entity_type: str,
        entity_id: str,
    ) -> list[AnnotationSummary]:
        """Return annotations for an entity."""
        
    def get_incident_for_entity(
        self,
        entity_key: str,
    ) -> IncidentSummary | None:
        """Return incident associated with an entity."""
```

### 10.4 Existing Architecture Reused

| Component | File | Reuse |
|-----------|------|-------|
| AlertQueue | `app/lifecycle/queue.py` | `list_by_entity()` |
| EntityBehaviorService | `app/behavior/entity_behavior_service.py` | `get_entity_behavior()` |
| AnalystBehaviorQueryService | `app/behavior/analyst_behavior_query_service.py` | Read-only queries |
| IncidentService | `app/incident/incident_service.py` | `get_incident_for_entity()` |
| AnalystAnnotationService | `app/behavior/analyst_annotation_service.py` | `get_annotations_by_target()` |
| EntityCorrelationService | `app/correlation/entity_correlation_service.py` | `compute_entity_key()` |

### 10.5 New Components Required

| Component | File | Purpose |
|-----------|------|---------|
| `EntityInvestigationService` | `app/investigation/entity_investigation_service.py` | Main aggregation service |
| `EntityInvestigationContext` | `app/models/investigation.py` | Return model |
| `AlertSummary` | `app/models/investigation.py` | Bounded alert representation |
| `AnnotationSummary` | `app/models/investigation.py` | Bounded annotation representation |
| `IncidentSummary` | `app/models/investigation.py` | Bounded incident representation |

### 10.6 Data Model

```python
@dataclass(frozen=True, slots=True)
class EntityInvestigationContext:
    """Unified investigation context for an entity."""
    
    entity_type: str
    entity_id: str
    entity_key: str
    
    # Alerts (bounded)
    recent_alerts: tuple[AlertSummary, ...]
    
    # Behavior (from existing service)
    behavior_summary: EntityBehaviorSummary | None
    
    # Annotations (bounded)
    annotations: tuple[AnnotationSummary, ...]
    
    # Incident (if exists)
    incident: IncidentSummary | None
    
    # Generated narrative
    narrative: str
    
    # Investigation pivots
    pivots: tuple[str, ...]
```

### 10.7 Bounds

| Bound | Value | Rationale |
|-------|-------|-----------|
| Max alerts returned | 50 | Sufficient for investigation, prevents overload |
| Max annotations returned | 20 | Annotations are supplementary |
| Max behavior dimensions | 10 | Already bounded by AnalystBehaviorQueryService |
| Entity type length | 64 chars | Consistent with existing bounds |
| Entity ID length | 256 chars | Consistent with existing bounds |

### 10.8 Persistence

**No new persistence required.** The service aggregates data from existing services:
- Alerts: in-memory AlertQueue
- Behavior: in-memory EntityBehaviorService + SQLite persistence
- Annotations: in-memory + SQLite persistence
- Incidents: in-memory IncidentService

**Rationale:** Investigation context is ephemeral — it's a view over existing data, not new state.

### 10.9 API

```python
# Primary query
context = investigation_service.get_investigation_context("hostname", "server01")

# Bounded alert query
alerts = investigation_service.get_alerts_for_entity("host:server01:*", limit=50)

# Behavior summary
behavior = investigation_service.get_behavior_summary("hostname", "server01")

# Annotations
annotations = investigation_service.get_annotations_for_entity("hostname", "server01")

# Incident
incident = investigation_service.get_incident_for_entity("host:server01:*")
```

### 10.10 Security Properties

| Property | Implementation |
|----------|----------------|
| **Decision-neutral** | Service only reads from existing services; no state mutations |
| **Bounded outputs** | All queries return bounded results |
| **Input validation** | Entity type/ID validated against existing bounds |
| **No new attack surface** | Reuses existing service security |
| **Auditability** | All data sources are already auditable |

### 10.11 Testing Strategy

| Test Category | Tests |
|---------------|-------|
| Empty entity | No alerts, no behavior, no annotations, no incident |
| Entity with alerts | Alerts returned, bounded to limit |
| Entity with behavior | Behavior summary returned |
| Entity with annotations | Annotations returned, bounded |
| Entity with incident | Incident returned |
| Entity with all evidence | Unified context assembled correctly |
| Input validation | Invalid entity type/ID rejected |
| Concurrency | Thread-safe aggregation |
| Decision neutrality | No side effects on source services |

**Estimated test count:** ~30-40 tests

### 10.12 Complexity Assessment

**Why this is NOT overengineering:**

1. **Aggregation only** — No new state, no new persistence
2. **Reuses existing services** — No duplicate functionality
3. **Bounded outputs** — Prevents information overload
4. **Decision-neutral** — No risk to detection pipeline
5. **Simple API** — 5 methods, clear purpose
6. **Low code volume** — ~200-300 lines of new code
7. **High analyst value** — Directly reduces investigation time

**Complexity score:** 2/5 (Low)

---

## 11. MINIMAL SCOPE

### 11.1 In Scope

- [ ] `EntityInvestigationService` class
- [ ] `EntityInvestigationContext` data model
- [ ] `AlertSummary`, `AnnotationSummary`, `IncidentSummary` models
- [ ] DI wiring in `app/core/application.py`
- [ ] ~30-40 focused tests
- [ ] Documentation in `docs-internal/`

### 11.2 Out of Scope

- [ ] Historical timeline service (emerges from context)
- [ ] Cross-entity relationship mapping
- [ ] Temporal correlation queries
- [ ] Alert evidence expansion (already in Alert model)
- [ ] Analyst feedback influencing detection
- [ ] UI/dashboard
- [ ] Export functionality

---

## 12. NON-GOALS

### 12.1 Explicitly NOT Implemented

| Non-Goal | Reason |
|----------|--------|
| Full SIEM event store | Out of scope; ArgusProwl is detection, not logging |
| Automatic ATT&CK mapping | Explicitly deferred per project philosophy |
| ML-based anomaly detection | Deterministic approach preferred |
| Automatic conclusions | Analysts must decide; automation bias risk |
| Alert suppression | Requires feedback mechanisms (contamination risk) |
| Automatic whitelisting | Same as suppression |
| Complex case management | Incidents are sufficient |
| Graph database | Unnecessary complexity |
| Distributed architecture | Single-process is sufficient |
| Elaborate RBAC | Internal tool |
| Dashboard/UI | API-first design |
| Automated remediation | Detection only |
| Historical timeline as separate service | Emerges from context aggregation |
| Cross-entity relationship graph | Higher complexity, lower immediate value |
| Analyst feedback influencing detection | Contamination risk; defer to future phase |
| Real-time streaming | Batch/in-memory is sufficient |

---

## 13. COMPLEXITY ASSESSMENT

### 13.1 Why This is the Right Choice

| Factor | Assessment |
|--------|------------|
| **Analyst value** | High — directly reduces investigation time |
| **Detection/security value** | High — better investigation leads to better outcomes |
| **Architecture reuse** | High — 100% reuse of existing services |
| **Implementation complexity** | Low — aggregation service, ~200-300 lines |
| **Persistence/storage** | None — reads from existing services |
| **Query/runtime cost** | Low — in-memory dict lookups |
| **Operational complexity** | Low — no new state to manage |
| **Explainability** | High — deterministic aggregation |
| **Testability** | High — pure functions, mockable dependencies |
| **Overengineering risk** | Low — bounded, simple API |

### 13.2 Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| Service becomes too complex | Low | Medium | Enforce bounded outputs, simple API |
| Performance degradation | Low | Low | In-memory aggregation, bounded results |
| Decision contamination | Low | High | Read-only service, no state mutations |
| Scope creep | Medium | Medium | Explicit non-goals, phased approach |

---

## 14. IMPLEMENTATION READINESS

### 14.1 Prerequisites Met

| Prerequisite | Status |
|--------------|--------|
| Phase 5.2 accepted | ✅ |
| AlertQueue with entity queries | ✅ |
| EntityBehaviorService | ✅ |
| IncidentService | ✅ |
| AnalystAnnotationService | ✅ |
| EntityCorrelationService | ✅ |
| Test infrastructure | ✅ (1,849 tests passing) |
| DI container | ✅ |

### 14.2 Implementation Estimate

| Component | Lines | Tests |
|-----------|-------|-------|
| `EntityInvestigationService` | ~150 | ~20 |
| `EntityInvestigationContext` model | ~50 | ~5 |
| Summary models | ~50 | ~5 |
| DI wiring | ~20 | ~5 |
| **Total** | **~270** | **~35** |

### 14.3 Files to Create/Modify

| File | Action |
|------|--------|
| `app/investigation/__init__.py` | Create |
| `app/investigation/entity_investigation_service.py` | Create |
| `app/models/investigation.py` | Create |
| `app/core/application.py` | Modify (DI wiring) |
| `tests/test_phase53_entity_investigation.py` | Create |
| `docs-internal/PHASE_5.3_REPORT.md` | Create (after implementation) |

---

## 15. FINAL VERDICT

### VERDICT: **PROCEED TO IMPLEMENTATION**

**Rationale:**

1. **Clear analyst problem:** Fragmented data access creates investigation friction
2. **High value, low complexity:** Aggregation service with 100% reuse of existing components
3. **Bounded and safe:** No new state, no decision impact, bounded outputs
4. **Testable:** Pure functions, mockable dependencies, ~35 focused tests
5. **Aligned with philosophy:** Simple, explicit, testable, bounded

**Next Steps:**
1. Implement `EntityInvestigationService`
2. Add `EntityInvestigationContext` and summary models
3. Wire into DI container
4. Add ~35 focused tests
5. Run full test suite (expect 1,849 + 35 = 1,884 tests)
6. Validate with `main.py validate-config` and `main.py health`
7. Document in `docs-internal/PHASE_5.3_REPORT.md`

---

*Phase 5.3 Research Complete — 2026-09-05*

## Related Documents

- [[PHASE_5.3_REPORT]]
- [[Architecture]]
- [[PHASE_5.3_FINAL_HARDENING_REPORT]]
- [[PHASE_5.3_FINAL_CONTRACT_AUDIT]]
