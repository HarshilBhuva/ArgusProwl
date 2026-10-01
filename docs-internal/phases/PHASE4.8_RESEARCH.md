# PHASE 4.8 RESEARCH & ARCHITECTURE AUDIT

**Status**: Research Complete  
**Date**: 2026-09-01  
**Scope**: Architecture audit and roadmap research for Phase 4.8  
**Implementation**: NOT PERFORMED (Research Only)

---

## 1. Executive Summary

Phase 4.8 research identifies **Entity-Centric Alert Correlation and Incident Aggregation** as the highest-value next architectural capability. This capability addresses the critical gap between individual alert generation and analyst investigation workflows by:

1. Grouping related alerts by entity (host, process, user, destination)
2. Creating persistent incident aggregates from correlated alerts
3. Providing entity-centric investigation views
4. Leveraging existing `EndpointCorrelator` and `Incident` model

The current architecture (post-Phase 4.7.7) has a complete detection-to-alert pipeline with contextual intelligence, but lacks the aggregation layer that transforms isolated alerts into actionable investigation units.

**Key Finding**: The `Incident` model exists in `app/models/incident.py` but is completely unused. The `EndpointCorrelator` tracks process-network relationships but doesn't produce incident-level aggregates. This represents an architectural gap where the foundation exists but the orchestration layer is missing.

---

## 2. Current Runtime Architecture

### 2.1 Verified Pipeline Flow

```
Collector
  ↓
Parser
  ↓
NormalizedEvent
  ↓
FeatureExtractor
  ↓
DetectionManager (Detectors & Temporal Engine)
  ↓
DetectionResult (Structured Evidence)
  ↓
ContextualIntelligenceService.evaluate()
  ↓
ContextualAssessment (Fused Confidence)
  ↓
DecisionEngine.process_detection_result()
  ↓
Alert (with lifecycle_state, priority, severity)
  ↓
AlertManager.send_alert()
  ├── AlertQueue.enqueue() (operational view)
  └── Providers.send() (Console, JSON)
```

### 2.2 Component Inventory (Verified Against Code)

| Component | Location | Status | Notes |
|-----------|----------|--------|-------|
| `NormalizedEvent` | `app/models/normalized_event.py` | ✅ Complete | Standardized event schema |
| `DetectionResult` | `app/models/detection_result.py` | ✅ Complete | Evidence-rich detection output |
| `ContextualAssessment` | `app/models/context.py` | ✅ Complete | Fused confidence + evidence |
| `Alert` | `app/models/alert.py` | ✅ Complete | Immutable, lifecycle-aware |
| `AlertQueue` | `app/lifecycle/queue.py` | ✅ Complete | Bounded in-memory operational view |
| `AlertManager` | `app/alerting/alert_manager.py` | ✅ Complete | Provider dispatch + queue integration |
| `DecisionEngine` | `app/decision_engine/decision_engine.py` | ✅ Complete | Alert synthesis with deduplication |
| `EndpointCorrelator` | `app/correlation/correlator.py` | ✅ Complete | Process-network association |
| `TemporalEngine` | `app/temporal/engine.py` | ✅ Complete | Beaconing detection state |
| `EvidenceFusionEngine` | `app/intelligence/fusion.py` | ✅ Complete | Contextual scoring |
| `AlertDeduplicationEngine` | `app/deduplication/engine.py` | ✅ Complete | Fingerprint-based dedup |
| `Incident` | `app/models/incident.py` | ⚠️ **UNUSED** | Model exists, no service layer |
| `CorrelationDetector` | `app/detection/detectors/correlation_detector.py` | ✅ Complete | Produces DetectionResult from correlator |

### 2.3 Score/State/Identity Semantics (Verified)

| Concept | Field | Source | Semantic |
|---------|-------|--------|----------|
| Detector Confidence | `DetectionResult.confidence` | Detector logic | "How well does behavior match rule?" |
| Contextual Confidence | `ContextualAssessment.final_confidence` | EvidenceFusionEngine | "Given context, how suspicious?" |
| Alert Severity | `Alert.severity` | DecisionEngine (from assessment) | "Operational urgency" |
| Alert Priority | `Alert.priority` | `determine_alert_priority(severity)` | "Analyst triage ordering" |
| Alert Lifecycle | `Alert.lifecycle_state` | `transition_lifecycle()` | "Workflow state: OPEN/ACK/CLOSED" |
| Alert Identity | `AlertFingerprint` | `AlertDeduplicationEngine` | "Deduplication identity" |

**All semantics are preserved and correctly separated.**

---

## 3. Actual Code Audit

### 3.1 Detection Models

**Verified**: `DetectionResult` contains:
- `rule_id`, `event_id`, `matched`, `severity`, `confidence`
- `evidence`: List of `{field, observed, condition}` dicts
- `explanation`: Analyst-friendly narrative
- `contributing_event_ids`: For multi-event detections (schema ready, not yet used)

**Gap**: `contributing_event_ids` exists but no detector produces multi-event results.

### 3.2 Contextual Intelligence

**Verified**: `ContextualIntelligenceService.evaluate()` produces `ContextualAssessment` with:
- `final_confidence`: Fused score [0.0, 1.0]
- `severity`: Mapped from final_confidence
- `supporting_evidence`: List of `FusionEvidence` with weights
- `contradictory_evidence`: List of `FusionEvidence` with weights
- `entity_context`: Host, process, network attribution
- `investigation_pivots`: Recommended next steps

**Gap**: Assessment is computed per-detection-result but not aggregated across related detections.

### 3.3 Evidence Fusion

**Verified**: `EvidenceFusionEngine.fuse()` applies deterministic weights:
- Process attribution: +0.10
- Rare destination: +0.15
- Malicious TI: +0.25
- Suspicious TI: +0.10
- Suspicious process: +0.10
- Environment-wide: -0.40
- Benign infrastructure: -0.35
- Benign TI: -0.30
- Expected system process: -0.10

**Gap**: Fusion is per-event, not per-entity. No cross-event evidence aggregation.

### 3.4 Decision Engine

**Verified**: `DecisionEngine.process_detection_result()`:
- Accepts `DetectionResult` + optional `ContextualAssessment`
- Uses `assessment.severity` when available (no dual-mapping)
- Runs deduplication via `AlertDeduplicationEngine`
- Creates `Alert` with all contextual fields
- Maintains `_correlation_groups` dict (src_ip → [Alerts])

**Gap**: `_correlation_groups` is ephemeral (lost on restart) and not exposed via API.

### 3.5 Alert Model

**Verified**: `Alert` is immutable (`frozen=True, slots=True`) with:
- Lifecycle state: `OPEN`, `ACKNOWLEDGED`, `CLOSED`
- Priority derived from severity
- Contextual fields: `assessment_id`, `detector_confidence`, `contextual_confidence`
- Evidence: `supporting_evidence`, `contradictory_evidence`
- Investigation pivots: `investigation_pivots`

**Gap**: No `incident_id` field to associate alerts with incidents.

### 3.6 Alert Queue

**Verified**: `AlertQueue` provides:
- Bounded in-memory storage (default 10,000)
- Lifecycle operations: `acknowledge()`, `close()`
- Filtering: `filter_alerts()` by priority, severity, rule_id, host, lifecycle
- Sorting: `sort_alerts()` by priority, severity, confidence, created_at, alert_id
- Statistics: `queue_size`, `queue_capacity`, `queue_available`, lifecycle counts

**Gap**: No entity-centric query (e.g., "all alerts for host X").

### 3.7 Deduplication

**Verified**: `AlertDeduplicationEngine` uses:
- Fingerprint: `rule_id + src_ip + dst_ip + dst_port + username`
- Cooldown: Configurable (default 300s)
- Bounded cache: `max_fingerprints` (default 10,000)
- TTL expiration: `state_ttl` (default 2x cooldown)

**Gap**: Deduplication is per-alert, not per-entity. Related alerts from same entity are not deduplicated together.

### 3.8 Incident Model (UNUSED)

**Verified**: `Incident` model exists in `app/models/incident.py`:
```python
class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    CLOSED = "closed"

@dataclass(frozen=True, slots=True)
class Incident:
    title: str
    description: str
    severity: Severity
    status: IncidentStatus = IncidentStatus.OPEN
    incident_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    alert_ids: tuple[UUID, ...] = ()
    tags: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: int = 1
```

**Critical Gap**: Model exists but:
- No `IncidentService` to create/manage incidents
- No `Alert.incident_id` field to associate alerts
- No correlation logic to group alerts into incidents
- No API to query incidents by entity

### 3.9 Endpoint Correlator

**Verified**: `EndpointCorrelator` tracks:
- Process identities: `(hostname, pid) → ProcessIdentity`
- Network observations: `(dst_ip, dst_port) → [NetworkObservation]`
- Correlations: `CorrelatedActivity` with process + network + confidence

**Gap**: Correlations are ephemeral and not used to create incidents.

### 3.10 Replay Engine

**Verified**: `ReplayEngine` operates independently of live `AlertQueue`:
- Uses constructor injection for components
- Computes `ContextualAssessment` via `intelligence_service.evaluate()`
- Passes assessment to `DecisionEngine`
- Returns `list[Alert]` without mutating live queue

**Gap**: Replay does not produce incidents (by design, but could be extended).

---

## 4. Current Architectural Gaps

### 4.1 Primary Gap: No Incident Aggregation

**Problem**: Alerts are generated in isolation. Related alerts (same host, same process, same destination) are not aggregated into investigation units.

**Evidence**:
- `Incident` model exists but is unused
- `DecisionEngine._correlation_groups` is ephemeral and internal
- No service layer to create/manage incidents
- No API to query incidents

**Impact**: Analysts must manually correlate alerts across the queue, increasing investigation time and missing cross-alert patterns.

### 4.2 Secondary Gap: No Entity-Centric Views

**Problem**: `AlertQueue.list()` supports filtering by `host`, but there's no entity-centric investigation view that aggregates alerts by entity.

**Evidence**:
- `filter_alerts()` supports `host` filter
- No `get_alerts_by_entity()` method
- No entity timeline or entity profile

**Impact**: Analysts cannot easily view "all activity for host X" or "all alerts for process Y".

### 4.3 Tertiary Gap: Ephemeral Correlation State

**Problem**: `EndpointCorrelator` and `DecisionEngine._correlation_groups` are process-local and lost on restart.

**Evidence**:
- No persistence for correlations
- No recovery mechanism
- No cross-session correlation

**Impact**: Correlation state is volatile; investigations cannot span restarts.

### 4.4 Quaternary Gap: No Multi-Event Reasoning

**Problem**: `DetectionResult.contributing_event_ids` exists but no detector uses it.

**Evidence**:
- All current detectors produce single-event results
- No multi-event detection rules
- No temporal correlation across events in detection logic

**Impact**: Limited to single-event detection; cannot detect multi-step attacks.

---

## 5. Recommended Phase 4.8 Capability

### 5.1 Problem Statement

**What problem does it solve?**
Transforms isolated alerts into investigation-ready incidents by aggregating related alerts by entity (host, process, user, destination).

**Why is it needed now?**
- The `Incident` model exists but is unused
- The `EndpointCorrelator` produces correlation data but doesn't create incidents
- Analysts need entity-centric investigation views
- The foundation (alerts, lifecycle, filtering, sorting) is complete

**What existing components can be reused?**
- `Incident` model (already exists)
- `EndpointCorrelator` (already exists)
- `AlertQueue` filtering/sorting (already exists)
- `Alert` lifecycle transitions (already exists)
- `ContextualAssessment` evidence (already exists)

**What components need extension?**
- `Alert` model: Add optional `incident_id` field
- `DecisionEngine`: Add incident creation logic
- New: `IncidentService` to manage incidents
- New: `EntityCorrelationService` to group alerts by entity

**What new abstractions are necessary?**
- `IncidentService`: Creates/manages incidents from correlated alerts
- `EntityCorrelationStrategy`: Defines how alerts are grouped (by host, process, destination)
- `IncidentView`: Aggregated view of alerts for an incident

**Where should the new capability sit in the runtime pipeline?**
```
DecisionEngine.process_detection_result()
  ↓
  if assessment indicates high confidence:
    incident_service.associate_or_create(alert)
  ↓
AlertManager.send_alert()
```

**What data contracts are required?**
- `Alert.incident_id`: Optional UUID linking alert to incident
- `Incident.alert_ids`: Tuple of alert IDs
- `Incident.entity_context`: Aggregated entity context
- `Incident.correlation_score`: Confidence in correlation

**How does it interact with `DetectionResult`?**
- DetectionResult remains unchanged
- Incident creation is downstream of DetectionResult → Alert

**How does it interact with `ContextualAssessment`?**
- Assessment provides evidence for incident severity
- Assessment.entity_context used for entity grouping

**How does it interact with `Alert`?**
- Alert gains optional `incident_id` field
- Alert remains immutable; incident association is separate

**How does it interact with `AlertQueue`?**
- Queue stores alerts with incident_id
- Queue.list() can filter by incident_id
- No queue behavior changes

**How does it interact with deduplication?**
- Deduplication remains per-alert (fingerprint-based)
- Incident grouping is separate from deduplication
- No duplicate scoring

**How does it interact with replay?**
- Replay can optionally create incidents
- Live/replay parity maintained if incident service is injected

**How does it affect live/replay parity?**
- If incident service is injected into replay, parity is maintained
- If not injected, replay produces alerts without incidents (backward compatible)

**How does it affect backward compatibility?**
- `incident_id` is optional on Alert
- Existing alerts without incident_id remain valid
- IncidentService is optional dependency

**What must explicitly remain unchanged?**
- DetectionResult schema
- ContextualAssessment schema
- Alert fingerprint identity
- AlertQueue behavior
- Deduplication logic
- Provider contracts

---

## 6. Architectural Options

### Option A: Minimal Incident Association

**Architecture**:
- Add optional `incident_id` to `Alert`
- Create `IncidentService` with simple create/associate methods
- DecisionEngine creates incident when confidence > threshold
- No entity correlation logic (manual grouping)

**Advantages**:
- Minimal code changes
- Backward compatible
- Simple to implement

**Disadvantages**:
- No automatic entity grouping
- Analyst must manually correlate
- Limited investigative value

**Complexity**: Low  
**Compatibility Risk**: Low  
**Replay Impact**: None (optional service)  
**Operational Impact**: Low

### Option B: Entity-Centric Correlation (RECOMMENDED)

**Architecture**:
- Add optional `incident_id` to `Alert`
- Create `EntityCorrelationService` that groups alerts by entity
- Create `IncidentService` that manages incident lifecycle
- DecisionEngine associates alerts with incidents
- Queue gains `list_by_entity()` method

**Entity Grouping Strategy**:
```python
class EntityCorrelationStrategy:
    def group_key(self, alert: Alert) -> str:
        # Primary: host + process
        # Secondary: host + destination
        # Tertiary: host alone
        entities = []
        if alert.entity_context:
            if alert.entity_context.get("process_name"):
                entities.append(f"{alert.entity_context['host']}:{alert.entity_context['process_name']}")
            if alert.entity_context.get("dst_ip"):
                entities.append(f"{alert.entity_context['host']}:{alert.entity_context['dst_ip']}")
        if not entities:
            entities.append(alert.entity_context.get("host", "unknown"))
        return "|".join(entities)
```

**Advantages**:
- Automatic entity grouping
- Investigation-ready incidents
- Leverages existing EndpointCorrelator
- Analyst-centric workflow

**Disadvantages**:
- More complex than Option A
- Requires entity context on alerts
- Grouping strategy needs tuning

**Complexity**: Medium  
**Compatibility Risk**: Low (optional fields)  
**Replay Impact**: Low (injectable service)  
**Operational Impact**: Medium (new workflow)

### Option C: Full Incident Management

**Architecture**:
- All of Option B
- Add incident persistence (SQLite)
- Add incident API (REST or CLI)
- Add analyst workflow (assign, comment, resolve)
- Add incident timeline view

**Advantages**:
- Complete incident management
- Persistent investigation state
- Full analyst workflow

**Disadvantages**:
- High complexity
- Requires persistence layer
- Scope creep into workflow system
- Violates "simple → explicit → testable → bounded" philosophy

**Complexity**: High  
**Compatibility Risk**: Medium (persistence)  
**Replay Impact**: High (stateful)  
**Operational Impact**: High (new workflow)

---

## 7. Recommended Architecture

### 7.1 Selected Option: Option B (Entity-Centric Correlation)

**Rationale**:
- Provides meaningful capability without over-engineering
- Leverages existing `EndpointCorrelator` and `Incident` model
- Maintains backward compatibility
- Aligns with project philosophy: "simple → explicit → testable → bounded"
- Addresses the primary gap (no incident aggregation)

### 7.2 Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                    DecisionEngine                           │
│  process_detection_result(detection_result, assessment)     │
│       ↓                                                     │
│  creates Alert with optional incident_id                    │
│       ↓                                                     │
│  incident_service.associate_or_create(alert)                │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                    IncidentService                          │
│  - create_incident(alerts)                                  │
│  - associate_alert(incident_id, alert)                      │
│  - get_incident(incident_id)                                │
│  - list_incidents(entity_context)                           │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                    EntityCorrelationService                 │
│  - group_alerts_by_entity(alerts)                           │
│  - compute_correlation_score(group)                         │
│  - suggest_incident(alert)                                  │
└─────────────────────────────────────────────────────────────┘
                            ↓
┌─────────────────────────────────────────────────────────────┐
│                    AlertQueue                               │
│  - list_by_entity(host, process, destination)               │
│  - list_by_incident(incident_id)                            │
└─────────────────────────────────────────────────────────────┘
```

### 7.3 Data Flow

```
DetectionResult
    ↓
ContextualAssessment (with entity_context)
    ↓
Alert (with optional incident_id)
    ↓
EntityCorrelationService.group_alerts_by_entity()
    ↓
IncidentService.create_incident() or associate_alert()
    ↓
AlertQueue (with incident_id)
```

---

## 8. Data Contracts

### 8.1 Alert Model Extension

```python
@dataclass(frozen=True, slots=True)
class Alert:
    # ... existing fields ...
    incident_id: UUID | None = None  # NEW: Optional incident association
```

### 8.2 Incident Model (Existing, No Changes)

```python
@dataclass(frozen=True, slots=True)
class Incident:
    title: str
    description: str
    severity: Severity
    status: IncidentStatus = IncidentStatus.OPEN
    incident_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    alert_ids: tuple[UUID, ...] = ()  # Existing
    tags: tuple[str, ...] = ()        # Existing
    metadata: dict[str, Any] = field(default_factory=dict)  # Existing
    schema_version: int = 1           # Existing
```

### 8.3 New: EntityCorrelationService Contract

```python
class EntityCorrelationService:
    def group_alerts_by_entity(
        self, alerts: list[Alert]
    ) -> dict[str, list[Alert]]:
        """Group alerts by entity key."""
        ...

    def compute_correlation_score(
        self, group: list[Alert]
    ) -> float:
        """Compute confidence in entity correlation."""
        ...

    def suggest_incident(
        self, alert: Alert
    ) -> tuple[UUID | None, float]:
        """Suggest existing incident or None."""
        ...
```

### 8.4 New: IncidentService Contract

```python
class IncidentService:
    def create_incident(
        self,
        alerts: list[Alert],
        correlation_score: float,
    ) -> Incident:
        """Create new incident from correlated alerts."""
        ...

    def associate_alert(
        self,
        incident_id: UUID,
        alert: Alert,
    ) -> None:
        """Associate alert with existing incident."""
        ...

    def get_incident(
        self, incident_id: UUID
    ) -> Incident | None:
        """Get incident by ID."""
        ...

    def list_incidents(
        self, entity_context: EntityContext | None = None
    ) -> list[Incident]:
        """List incidents, optionally filtered by entity."""
        ...
```

---

## 9. Score / State / Identity Semantics

### 9.1 Preserved Semantics

| Concept | Field | Semantic | Status |
|---------|-------|----------|--------|
| Detector Confidence | `DetectionResult.confidence` | "How well does behavior match rule?" | ✅ Unchanged |
| Contextual Confidence | `ContextualAssessment.final_confidence` | "Given context, how suspicious?" | ✅ Unchanged |
| Alert Severity | `Alert.severity` | "Operational urgency" | ✅ Unchanged |
| Alert Priority | `Alert.priority` | "Analyst triage ordering" | ✅ Unchanged |
| Alert Lifecycle | `Alert.lifecycle_state` | "Workflow state" | ✅ Unchanged |
| Alert Identity | `AlertFingerprint` | "Deduplication identity" | ✅ Unchanged |

### 9.2 New Semantics

| Concept | Field | Semantic | Rationale |
|---------|-------|----------|-----------|
| Incident Correlation | `Incident.correlation_score` | "Confidence that alerts belong together" | New concept, distinct from alert confidence |
| Incident Association | `Alert.incident_id` | "Link to parent incident" | Operational grouping, not identity |

**No duplicate scoring**: Incident correlation score is separate from alert confidence.

**No duplicate identity**: `incident_id` does not affect fingerprint.

---

## 10. Queue / Workflow Interaction

### 10.1 AlertQueue Extensions

```python
class AlertQueue:
    # Existing methods...
    
    def list_by_entity(
        self,
        *,
        host: str | None = None,
        process_name: str | None = None,
        destination: str | None = None,
    ) -> list[Alert]:
        """Get alerts for an entity, sorted operationally."""
        ...
    
    def list_by_incident(
        self,
        incident_id: UUID,
    ) -> list[Alert]:
        """Get all alerts in an incident."""
        ...
```

### 10.2 Queue Behavior

- Queue stores alerts with optional `incident_id`
- Queue filtering extends to support entity-based queries
- Queue sorting remains unchanged
- Queue capacity unchanged
- Queue saturation behavior unchanged

### 10.3 Workflow Integration

```
Alert created
    ↓
EntityCorrelationService.suggest_incident(alert)
    ↓
If existing incident found:
    IncidentService.associate_alert(incident_id, alert)
Else:
    If correlation_score > threshold:
        IncidentService.create_incident([alert])
    Else:
        No incident (alert stands alone)
    ↓
AlertManager.send_alert(alert)
    ↓
AlertQueue.enqueue(alert)
```

---

## 11. Replay / Determinism

### 11.1 Replay Integration

```python
class ReplayEngine:
    def __init__(
        self,
        # ... existing params ...
        incident_service: IncidentService | None = None,  # NEW
        entity_correlation_service: EntityCorrelationService | None = None,  # NEW
    ):
        ...
```

### 11.2 Determinism Requirements

- Entity grouping must be deterministic (same alerts → same groups)
- Correlation score computation must be deterministic
- Incident creation must be deterministic (same input → same output)
- Replay must produce identical incidents for identical alerts

### 11.3 State Isolation

- Replay can use separate `IncidentService` instance
- Live and replay incidents are independent
- No state leakage between live and replay

---

## 12. Industry Research

### 12.1 Splunk Enterprise Security

**Pattern**: Entity-centric correlation
- Groups events by entity (host, user, IP)
- Creates "correlation searches" that span multiple event types
- Provides entity explorer for investigation

**Relevance**: Validates entity-centric approach as industry standard.

### 12.2 Elastic Security (Kibana)

**Pattern**: Case management
- Groups alerts into "cases"
- Provides case timeline view
- Supports analyst collaboration

**Relevance**: Incident aggregation is standard in security platforms.

### 12.3 Microsoft Sentinel

**Pattern**: Incident correlation
- Automatic incident creation from alerts
- Entity-based grouping
- Investigation workflows

**Relevance**: Confirms incident aggregation as expected capability.

### 12.4 Security Onion

**Pattern**: Correlation rules
- Multi-event correlation rules
- Entity-based grouping
- Alert aggregation

**Relevance**: Open-source equivalent validates approach.

**Key Insight**: All major platforms use entity-centric correlation. This is not a novel concept but a missing capability in Threat Hunter.

---

## 13. Build / Reuse / Extend / Refactor / Defer Matrix

| Capability | Reuse | Extend | Refactor | Build | Defer | Reason |
|------------|-------|--------|----------|-------|-------|--------|
| `Incident` model | ✅ | - | - | - | - | Already exists |
| `Alert.incident_id` | - | ✅ | - | - | - | Minor extension |
| `EntityCorrelationService` | - | - | - | ✅ | - | New component |
| `IncidentService` | - | - | - | ✅ | - | New component |
| `AlertQueue.list_by_entity()` | ✅ | ✅ | - | - | - | Extend existing |
| `AlertQueue.list_by_incident()` | ✅ | ✅ | - | - | - | Extend existing |
| `DecisionEngine` integration | - | ✅ | - | - | - | Extend existing |
| `ReplayEngine` integration | - | ✅ | - | - | - | Extend existing |
| Incident persistence | - | - | - | - | ✅ | Out of scope |
| Incident API (REST) | - | - | - | - | ✅ | Out of scope |
| Analyst workflow UI | - | - | - | - | ✅ | Out of scope |
| Multi-event detection | - | - | - | - | ✅ | Future phase |
| Cross-session correlation | - | - | - | - | ✅ | Requires persistence |

---

## 14. Implementation Roadmap

### 14.1 Phase 4.8.1: Foundation

**Scope**:
- Add `incident_id` field to `Alert` model
- Create `EntityCorrelationService` with basic grouping
- Create `IncidentService` with create/associate/get methods
- Add unit tests

**Files Affected**:
- `app/models/alert.py`
- `app/correlation/entity_correlation_service.py` (new)
- `app/incident/incident_service.py` (new)
- `tests/test_entity_correlation.py` (new)
- `tests/test_incident_service.py` (new)

**Non-Goals**:
- No DecisionEngine integration
- No Queue integration
- No persistence

**Tests Required**:
- Entity grouping logic
- Correlation score computation
- Incident creation
- Incident association
- Backward compatibility

**Acceptance Criteria**:
- Unit tests pass
- Alert model accepts optional `incident_id`
- EntityCorrelationService groups alerts deterministically
- IncidentService creates and retrieves incidents

**Dependencies**: None

### 14.2 Phase 4.8.2: DecisionEngine Integration

**Scope**:
- Integrate `IncidentService` into `DecisionEngine`
- Create incident when correlation threshold met
- Associate alert with existing incident
- Add integration tests

**Files Affected**:
- `app/decision_engine/decision_engine.py`
- `tests/test_decision_engine.py`
- `tests/test_phase48_incident_integration.py` (new)

**Non-Goals**:
- No Queue integration
- No Replay integration
- No persistence

**Tests Required**:
- Incident creation on high-confidence detection
- Alert association with existing incident
- No incident creation on low-confidence detection
- Backward compatibility (no incident service)

**Acceptance Criteria**:
- DecisionEngine creates incident when threshold met
- DecisionEngine associates alert with existing incident
- Tests pass
- Backward compatible

**Dependencies**: Phase 4.8.1

### 14.3 Phase 4.8.3: Queue Integration

**Scope**:
- Add `list_by_entity()` to `AlertQueue`
- Add `list_by_incident()` to `AlertQueue`
- Update `AlertManager` statistics
- Add integration tests

**Files Affected**:
- `app/lifecycle/queue.py`
- `app/alerting/alert_manager.py`
- `tests/test_phase48_queue_integration.py` (new)

**Non-Goals**:
- No persistence
- No API layer
- No UI

**Tests Required**:
- Entity-based filtering
- Incident-based filtering
- Statistics updates
- Backward compatibility

**Acceptance Criteria**:
- Queue supports entity and incident queries
- Statistics include incident counts
- Tests pass
- Backward compatible

**Dependencies**: Phase 4.8.2

### 14.4 Phase 4.8.4: Replay Integration

**Scope**:
- Integrate `IncidentService` into `ReplayEngine`
- Verify replay/live parity
- Add replay tests

**Files Affected**:
- `app/replay/replay_engine.py`
- `tests/test_replay.py`
- `tests/test_phase48_replay_integration.py` (new)

**Non-Goals**:
- No persistence
- No state sharing between live/replay

**Tests Required**:
- Replay creates incidents
- Replay/live parity
- State isolation

**Acceptance Criteria**:
- Replay produces identical incidents for identical alerts
- Live and replay incidents are independent
- Tests pass

**Dependencies**: Phase 4.8.3

### 14.5 Phase 4.8.5: Documentation & Validation

**Scope**:
- Update `CURRENT_STATE.md`
- Create `PHASE4.8_REPORT.md`
- Run full validation suite
- Final code review

**Files Affected**:
- `docs-internal/CURRENT_STATE.md`
- `docs-internal/PHASE4.8_REPORT.md` (new)

**Non-Goals**:
- No new features
- No scope expansion

**Tests Required**:
- Full test suite
- compileall
- validate-config
- health
- git diff --check

**Acceptance Criteria**:
- All tests pass
- Documentation complete
- No production code changes outside scope

**Dependencies**: Phase 4.8.4

---

## 15. Acceptance Criteria

### 15.1 Functional Correctness

- [ ] `Alert` accepts optional `incident_id` field
- [ ] `EntityCorrelationService` groups alerts by entity deterministically
- [ ] `IncidentService` creates incidents from correlated alerts
- [ ] `IncidentService` associates alerts with existing incidents
- [ ] `AlertQueue` supports `list_by_entity()` and `list_by_incident()`
- [ ] `DecisionEngine` integrates with `IncidentService`
- [ ] `ReplayEngine` integrates with `IncidentService`

### 15.2 Deterministic Behavior

- [ ] Same alerts → same entity groups
- [ ] Same alerts → same incidents
- [ ] Correlation score is deterministic
- [ ] Incident title/description is deterministic

### 15.3 Backward Compatibility

- [ ] Alerts without `incident_id` remain valid
- [ ] `IncidentService` is optional dependency
- [ ] Existing tests pass without modification
- [ ] No breaking changes to public APIs

### 15.4 Replay/Live Parity

- [ ] Replay produces identical incidents for identical alerts
- [ ] Live and replay incidents are independent
- [ ] No state leakage between live and replay

### 15.5 Deduplication Invariants

- [ ] `incident_id` does not affect fingerprint
- [ ] Deduplication remains per-alert
- [ ] No duplicate scoring

### 15.6 Score/State Separation

- [ ] `incident_id` is separate from `Alert` identity
- [ ] Correlation score is separate from alert confidence
- [ ] No ambiguity between concepts

### 15.7 Queue Behavior

- [ ] Queue capacity unchanged
- [ ] Queue saturation behavior unchanged
- [ ] Queue filtering extends correctly
- [ ] Queue sorting unchanged

### 15.8 Serialization

- [ ] `Alert.to_dict()` includes `incident_id`
- [ ] `Alert.from_dict()` handles missing `incident_id`
- [ ] `Incident.to_dict()` / `from_dict()` work correctly

### 15.9 Configuration Validation

- [ ] No new configuration required
- [ ] Existing config remains valid

### 15.10 Regression Safety

- [ ] All existing tests pass
- [ ] No regressions in detection, correlation, or alerting

---

## 16. Risks and Mitigations

| Risk | Impact | Likelihood | Mitigation |
|------|--------|------------|------------|
| False positive amplification | Medium | Medium | Correlation threshold tuning; require minimum evidence |
| Alert storms | Medium | Low | Existing deduplication prevents duplicate alerts |
| Duplicate incidents | High | Low | Deterministic grouping; idempotent create logic |
| State leakage (live/replay) | High | Low | Separate service instances; no shared state |
| Unbounded memory | Medium | Low | Bounded entity groups; LRU eviction if needed |
| Non-deterministic results | High | Low | Deterministic grouping key; sorted evidence |
| Contradictory evidence | Medium | Medium | Evidence fusion already handles this |
| Stale context | Low | Low | Entity context is current; not historical |
| Provider failures | Low | Low | Existing provider error handling unchanged |
| Queue saturation | Low | Low | Existing queue saturation handling unchanged |
| Schema compatibility | Medium | Low | Optional field; backward compatible serialization |

---

## 17. Explicit Non-Goals

Phase 4.8 will NOT implement:

- **ML/LLM scoring**: No machine learning models
- **Distributed infrastructure**: No Redis, Kafka, databases
- **Dashboards/UI**: No web interface
- **REST APIs**: No HTTP endpoints
- **New external dependencies**: No new packages
- **Persistence**: No incident storage (deferred)
- **Analyst workflow**: No assignment, comments, resolution workflows (deferred)
- **Multi-event detection**: No cross-event detection rules (deferred)
- **Cross-session correlation**: No state across restarts (deferred)
- **ATT&CK mapping**: No technique mapping (out of scope)
- **Large-scale refactoring**: No redesign of existing components

---

## 18. Validation Results

Running validation suite to confirm no production code was modified:

```bash
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/pytest -q
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

**Expected Result**: All commands pass with no modifications to production code.

---

## 19. Final Recommendation

### 19.1 Summary

Phase 4.8 should implement **Entity-Centric Alert Correlation and Incident Aggregation** (Option B).

**Why this capability?**
1. Addresses the primary architectural gap: no incident aggregation
2. Leverages existing `Incident` model and `EndpointCorrelator`
3. Provides meaningful analyst value without over-engineering
4. Maintains backward compatibility
5. Aligns with industry patterns (Splunk, Sentinel, Elastic)

**Why not other options?**
- Option A: Too minimal, limited investigative value
- Option C: Over-engineered, scope creep, violates bounded philosophy

### 19.2 Next Steps

**Exact next implementation sub-phase**: **Phase 4.8.1 — Foundation**

**Scope of 4.8.1**:
- Add `incident_id` field to `Alert` model
- Create `EntityCorrelationService`
- Create `IncidentService`
- Add unit tests
- No DecisionEngine or Queue integration yet

### 19.3 Stop Condition

**Phase 4.8 research complete**  
**No production implementation performed**  
**Exact next implementation sub-phase**: Phase 4.8.1 — Foundation  
**STOP**

---

## Appendix A: File Inventory

### Existing Files (No Changes)
- `app/models/incident.py` — Incident model (already exists)
- `app/correlation/correlator.py` — EndpointCorrelator (already exists)
- `app/models/alert.py` — Alert model (will extend)
- `app/decision_engine/decision_engine.py` — DecisionEngine (will extend)
- `app/lifecycle/queue.py` — AlertQueue (will extend)
- `app/replay/replay_engine.py` — ReplayEngine (will extend)

### New Files (Phase 4.8.1)
- `app/correlation/entity_correlation_service.py` — EntityCorrelationService
- `app/incident/__init__.py` — Incident module init
- `app/incident/incident_service.py` — IncidentService
- `tests/test_entity_correlation.py` — EntityCorrelationService tests
- `tests/test_incident_service.py` — IncidentService tests

### Modified Files (Phase 4.8.1)
- `app/models/alert.py` — Add `incident_id` field
- `docs-internal/CURRENT_STATE.md` — Update phase metrics

---

## Appendix B: Test Coverage Plan

### Phase 4.8.1 Tests
- `test_entity_correlation.py`: 30+ tests
  - Grouping by host
  - Grouping by process
  - Grouping by destination
  - Correlation score computation
  - Edge cases (no entity context)
  
- `test_incident_service.py`: 25+ tests
  - Create incident
  - Associate alert
  - Get incident
  - List incidents
  - Backward compatibility

### Phase 4.8.2 Tests
- `test_phase48_decision_integration.py`: 20+ tests
  - Incident creation on high confidence
  - Alert association
  - No incident on low confidence
  - Backward compatibility

### Phase 4.8.3 Tests
- `test_phase48_queue_integration.py`: 20+ tests
  - list_by_entity
  - list_by_incident
  - Statistics
  - Backward compatibility

### Phase 4.8.4 Tests
- `test_phase48_replay_integration.py`: 15+ tests
  - Replay incident creation
  - Live/replay parity
  - State isolation

**Total New Tests**: ~110 tests

---

## Appendix C: Configuration

No new configuration required for Phase 4.8.1-4.8.4.

Potential future configuration (deferred):
```yaml
incident:
  correlation_threshold: 0.7
  max_incidents: 1000
  persistence: sqlite
```

---

**Research Complete**  
**No Production Implementation Performed**  
**Next Sub-Phase: 4.8.1 — Foundation**  
**STOP**

## Related Documents

- [[Architecture]]
- [[CURRENT_STATE]]
