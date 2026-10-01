# PHASE 5.4 RESEARCH REPORT

**Date**: 2026-09-05  
**Phase**: 5.4 — Architecture Research  
**Status**: RESEARCH ONLY — Awaiting Approval

---

## 1. Current Capability Baseline

### 1.1 Ingestion & Normalization
- **Collectors**: Zeek (`conn.log`), Sysmon, Auditd, Suricata, Windows Event Logs
- **Normalization**: `NormalizedEvent` schema with host, src_ip, dst_ip, username, process_name, pid, command_line, protocol, dst_port
- **Parser isolation**: Source-specific parsers feed into canonical model

### 1.2 Detection
- **Temporal**: Beaconing detection via `TemporalEngine` (periodicity scoring, sliding window)
- **Correlation**: `EndpointCorrelator` (process ↔ network), `CrossDetectorCorrelator` (multi-detector sequences)
- **Behavioral**: `EntityBehaviorDetector` (first-seen, rare values)
- **Network**: Port scan, SYN scan, horizontal/vertical scan, connection flood, failed connections, long connection
- **Event Count**: Correlation detector for repeated events
- **Rule loading**: YAML-backed `RuleLoader` with validation

### 1.3 Context & Intelligence
- **Threat Intel**: `InMemoryThreatIntelProvider` with IP/domain reputation lookups
- **Prevalence**: `EnvironmentPrevalenceTracker` for destination rarity scoring
- **Fusion**: `EvidenceFusionEngine` combines detection results with contextual signals
- **Assessment**: `ContextualAssessment` with supporting/contradictory evidence

### 1.4 Decision Engine
- **Deduplication**: `AlertDeduplicationEngine` with fingerprint-based cooldown
- **Severity normalization**: Maps contextual confidence to severity
- **Incident correlation**: `IncidentService` with entity-centric grouping
- **Behavioral summary**: Attaches behavior context to alerts

### 1.5 Alert Management
- **Queue**: `AlertQueue` (bounded in-memory, max 10,000)
- **Lifecycle**: OPEN → ACKNOWLEDGED → CLOSED transitions
- **Filtering**: By priority, severity, rule_id, host, lifecycle state
- **Sorting**: Deterministic by priority, severity, confidence, timestamp

### 1.6 Entity Behavior
- **Profiles**: `EntityBehaviorProfile` with maturity states (EMPTY/WARMING/MATURE/STALE)
- **Baseline classification**: BASELINE_UNAVAILABLE/WARMING/NEW_VALUE/RARE_VALUE/ESTABLISHED
- **Evidence**: `BaselineEvidence` with reason codes and deterministic explanations
- **Persistence**: `EntityBehaviorPersistence` (SQLite, optional, Phase 5.1.8)

### 1.7 Analyst Context
- **Annotations**: `AnalystAnnotationService` (append-only, tombstone support, Phase 5.2)
- **Behavior queries**: `AnalystBehaviorQueryService` (read-only, bounded, Phase 5.1.9)
- **Investigation context**: `InvestigationContextService` (aggregates evidence from multiple sources, Phase 5.3)

### 1.8 Incidents
- **Lifecycle**: OPEN → INVESTIGATING → RESOLVED → CLOSED
- **Entity correlation**: Deterministic grouping via `EntityCorrelationService`
- **Alert association**: Automatic incident creation on entity grouping

### 1.9 Persistence
- **Behavior state**: SQLite-backed, LRU eviction, optional (Phase 5.1.8)
- **Annotations**: SQLite-backed, bounded (50 per target, 10,000 total), Phase 5.2
- **Alerts**: In-memory only (AlertQueue), no persistence
- **Incidents**: In-memory only (IncidentService), no persistence

### 1.10 Configuration
- **YAML-based**: `ConfigManager` with validation
- **Sections**: storage, events, reliability, temporal, endpoint_correlation, event_count, sysmon, windows_event_log, linux_audit, behavior, baseline
- **DI wiring**: `ServiceContainer` with singleton/transient registration

### 1.11 APIs/Services
- **Health**: `HealthService` with component checks
- **CLI**: `main.py` with start, health, replay, validate-config commands
- **Replay**: `ReplayEngine` with isolated state for testing

### 1.12 Test Suite
- **Total tests**: 1,911
- **Pass rate**: 100%
- **Phase 5.3 tests**: 62 (investigation context)

---

## 2. Top 5 Remaining Analyst/Security Gaps

### Gap 1: No Persistent Alert Storage

**Problem**: Alerts exist only in-memory in `AlertQueue`. On restart, all alert history is lost. Analysts cannot investigate historical patterns or trends.

**Affected workflow**: Historical investigation, trend analysis, incident review, compliance auditing

**Existing supporting capabilities**:
- `AlertQueue` with filtering/sorting (Phase 4.7.5B)
- `SQLiteAdapter` storage infrastructure (Phase 1)
- `EntityBehaviorPersistence` pattern (Phase 5.1.8)
- `AnalystAnnotationPersistence` pattern (Phase 5.2)

**Missing capability**: Persistent alert storage with timeline queries

**Security value**: HIGH — Enables historical investigation, trend detection, compliance auditing

**Implementation complexity**: LOW — Reuses existing SQLite infrastructure, follows established patterns

**Risk of overengineering**: LOW — Bounded storage with LRU eviction, no new query language needed

---

### Gap 2: No Entity Timeline View

**Problem**: Analysts cannot see "what happened on this host over time" — a chronological view of events, alerts, annotations, and behavior changes.

**Affected workflow**: Incident investigation, threat hunting, forensic analysis

**Existing supporting capabilities**:
- `InvestigationContextService` aggregates evidence (Phase 5.3)
- `AlertQueue.list_by_entity()` for entity-specific alerts
- `AnalystBehaviorQueryService.get_entity_behavior()` for behavior profiles
- `AnalystAnnotationService.get_annotations_by_target()` for annotations

**Missing capability**: Timeline query that combines alerts, events, annotations chronologically

**Security value**: HIGH — Critical for incident investigation and forensic analysis

**Implementation complexity**: MEDIUM — Requires persistent storage (Gap 1) + timeline query service

**Risk of overengineering**: MEDIUM — Could become a full SIEM event store if not bounded

---

### Gap 3: Limited Cross-Entity Correlation

**Problem**: Current correlation is host-centric. Analysts cannot easily answer "what other hosts are communicating with this IP?" or "what processes on this host are communicating with suspicious destinations?"

**Affected workflow**: Threat hunting, lateral movement detection, C2 investigation

**Existing supporting capabilities**:
- `EntityCorrelationService` for alert grouping (Phase 4.8)
- `EndpointCorrelator` for process ↔ network correlation (Phase 4.6)
- `InvestigationContextService` for single-entity context (Phase 5.3)

**Missing capability**: Cross-entity correlation queries (e.g., "show me all hosts communicating with this IP")

**Security value**: MEDIUM-HIGH — Important for lateral movement detection

**Implementation complexity**: HIGH — Requires fundamental changes to correlation model or new query layer

**Risk of overengineering**: HIGH — Could tempt graph database or distributed infrastructure

---

### Gap 4: No Alert Search or Advanced Filtering

**Problem**: Alert filtering is limited to basic criteria (priority, severity, rule_id, host, lifecycle state). No full-text search, no date range queries, no compound filters.

**Affected workflow**: Alert triage, investigation, reporting

**Existing supporting capabilities**:
- `filter_alerts()` function (Phase 4.7.5B)
- `AlertQueue.list()` with basic filters

**Missing capability**: Advanced search with date ranges, text search, compound filters

**Security value**: MEDIUM — Improves investigation efficiency

**Implementation complexity**: MEDIUM — Requires persistent storage + query layer

**Risk of overengineering**: MEDIUM — Could become full-text search engine if not bounded

---

### Gap 5: No Behavioral Trend Analysis

**Problem**: Behavior profiles track current state but don't provide trend analysis (e.g., "is this host communicating with more destinations than usual?").

**Affected workflow**: Baseline establishment, anomaly detection, trend analysis

**Existing supporting capabilities**:
- `EntityBehaviorService` with maturity states
- `BaselineClassification` with reason codes
- `EntityBehaviorPersistence` for state continuity

**Missing capability**: Trend analysis (e.g., "destination count increasing over time")

**Security value**: MEDIUM — Important for detecting behavioral changes

**Implementation complexity**: MEDIUM — Requires historical behavior data + trend analysis logic

**Risk of overengineering**: LOW — Can be bounded to simple counters and comparisons

---

## 3. Original Roadmap Alignment

### Phase 5 — IOC Enrichment
- **Current state**: In-memory threat intel provider exists (Phase 4.6B)
- **Gap**: No persistent threat intel storage, no external feed integration
- **Recommendation**: Persistent alert storage complements enrichment by providing context for threat intel decisions

### Phase 6 — Correlation
- **Current state**: Entity-centric correlation exists (Phase 4.8), cross-detector correlation (Phase 4.9.6)
- **Gap**: Host-centric limitation, no cross-entity queries
- **Recommendation**: Persistent alerts enable historical correlation analysis; cross-entity correlation deferred to Phase 6

### Phase 7 — Dashboard / Investigation Workflow
- **Current state**: No dashboard, basic CLI output
- **Gap**: No persistent data layer for dashboard to query
- **Recommendation**: Persistent alert storage is prerequisite for Phase 7 dashboard

### Phase 8 — Automation
- **Current state**: No automation capabilities
- **Gap**: No decision history, no automation triggers
- **Recommendation**: Persistent state enables automation; deferred to Phase 8

### Alignment Assessment
**Persistent alert storage** completes Phase 5 (enrichment/context) by making investigation context durable, and prepares for Phase 7 (dashboard) by providing persistent data layer. It does NOT jump ahead to Phase 6 (correlation expansion) or Phase 8 (automation).

---

## 4. Candidate Comparison

| Candidate | Analyst Value | Complexity | Roadmap Alignment | Risk | Selected |
|-----------|--------------|------------|-------------------|------|----------|
| **Persistent alert storage** | HIGH | LOW | Completes Phase 5, enables Phase 7 | LOW | **YES** |
| Cross-entity correlation | MEDIUM-HIGH | HIGH | Phase 6 | HIGH | No |
| Entity timeline view | HIGH | MEDIUM | Enables Phase 7 | MEDIUM | Deferred (requires #1) |
| Alert search/filtering | MEDIUM | MEDIUM | Enables Phase 7 | MEDIUM | Deferred (requires #1) |
| Behavioral trend analysis | MEDIUM | MEDIUM | Phase 5 extension | LOW | Deferred |
| IOC enrichment completion | LOW | LOW | Phase 5 completion | LOW | No (low value) |
| Dashboard backend | N/A | HIGH | Phase 7 | HIGH | No (Phase 7) |

---

## 5. #1 Recommendation: Persistent Alert Storage

### PHASE 5.4
**Name**: Persistent Alert Storage with Timeline Queries

**Problem**: Alerts exist only in-memory. On restart, all alert history is lost. Analysts cannot perform historical investigation, trend analysis, or compliance auditing.

**Why now**: 
- Phase 5.3 established investigation context service (read-only aggregation)
- Phase 5.2 established annotation persistence pattern
- Phase 5.1.8 established behavior persistence pattern
- Persistent alerts are prerequisite for Phase 7 dashboard
- Low complexity, high value

**Analyst value**:
- Historical investigation (what alerts fired on this host last week?)
- Trend analysis (is alert volume increasing?)
- Compliance auditing (what alerts existed during incident timeline?)
- Incident review (what was the alert history before this incident?)

**Security value**:
- Enables forensic analysis
- Supports compliance requirements
- Improves incident response time
- Provides audit trail

**Existing components reused**:
- `SQLiteAdapter` storage infrastructure
- `Alert` model (already exists)
- `AlertQueue` filtering/sorting logic
- `EntityCorrelationService` for entity-key computation
- `IncidentService` for incident association
- DI container for wiring

**New components potentially required**:
- `AlertPersistence` (SQLite-backed, follows `EntityBehaviorPersistence` pattern)
- `AlertRepository` (repository pattern, follows existing pattern)
- `AlertTimelineQueryService` (timeline queries, read-only)
- Configuration for persistence (enabled/disabled, db_path, max_alerts)

**Boundaries**:
- Bounded storage: max 100,000 alerts (configurable)
- LRU eviction: oldest alerts evicted when at capacity
- Read-only queries: no modification of alert state
- Replay-safe: isolated storage per replay run
- Decision-neutral: persistence does not affect detection

**Risks**:
- Storage corruption: graceful degradation (load empty state)
- Performance: bounded queries, indexed by created_at
- Complexity: low (follows existing patterns)
- Scope creep: bounded to alert storage only, no event store

**Why alternatives were rejected**:
- **Cross-entity correlation**: High complexity, fundamental model changes, deferred to Phase 6
- **Entity timeline view**: Requires persistent alerts first (this phase)
- **Alert search**: Requires persistent alerts first (this phase)
- **IOC enrichment completion**: Low analyst value, in-memory provider sufficient for now
- **Dashboard backend**: Phase 7 scope, requires persistent data layer first

---

## 6. Security/Analyst Gap Analysis

### What analysts can investigate today:
- Single-entity investigation context (alerts, behavior, annotations, incident)
- Alert filtering by priority, severity, host, lifecycle state
- Behavioral profiles for entities
- Analyst annotations

### What information is fragmented:
- Alert history is lost on restart
- No timeline view across alerts, events, annotations
- No cross-entity correlation queries
- No historical behavior trends

### Important security questions that cannot be answered:
- "What alerts fired on this host last week?"
- "Is this host's behavior changing over time?"
- "What other hosts communicated with this IP in the past?"
- "What was the alert timeline during this incident?"

### Where analysts manually connect evidence:
- Must manually correlate alerts across time (no timeline view)
- Must manually check behavior profiles (no trend analysis)
- Must manually search annotations (no full-text search)

### Weakest existing capability:
- **Alert persistence**: Non-existent (in-memory only)
- **Incident persistence**: Non-existent (in-memory only)
- **Cross-entity queries**: Limited to host-centric correlation

### Highest-value missing capability:
- **Persistent alert storage**: Enables all historical investigation

---

## 7. Explicit Evaluation of Possibilities

### A. IOC Enrichment Completion
**Verdict**: REJECTED — Low analyst value. In-memory threat intel provider is sufficient for current use case. External feed integration is out of scope.

### B. Investigation/Evidence Expansion
**Verdict**: DEFERRED — Investigation context service (Phase 5.3) provides good foundation. Expansion to timeline view requires persistent alerts first.

### C. Correlation Expansion
**Verdict**: REJECTED — High complexity, fundamental model changes. Cross-entity correlation is Phase 6 scope. Host-centric correlation is sufficient for now.

### D. Historical Investigation
**Verdict**: SELECTED (partial) — Persistent alert storage enables historical investigation. Full timeline view deferred to follow-up phase.

### E. Entity Relationship Analysis
**Verdict**: REJECTED — Would require graph database or complex in-memory graph. Out of scope per guardrails.

### F. Dashboard Readiness
**Verdict**: PREREQUISITE — Persistent alert storage is prerequisite for Phase 7 dashboard. Backend maturity is good, but lacks persistent data layer.

### G. Automation Readiness
**Verdict**: DEFERRED — Automation requires stable API and persistent state. Persistent alerts help, but automation is Phase 8 scope.

---

## 8. Rejected Complexity

The following are explicitly rejected for Phase 5.4:

- **Full SIEM event-store architecture**: Out of scope. Only alerts need persistence, not raw events.
- **Graph database**: Out of scope. In-memory correlation is sufficient.
- **Distributed event infrastructure**: Out of scope. Single-host deployment.
- **ML anomaly detection**: Out of scope. Behavioral baselines are rule-based.
- **Automatic analyst conclusions**: Out of scope. Decision-neutral design.
- **Automatic remediation**: Out of scope. Phase 8 scope.
- **Broad case-management platform**: Out of scope. Incidents are simple.
- **Speculative RBAC framework**: Out of scope. Single-admin deployment.
- **Large UI subsystem**: Out of scope. Phase 7 scope.
- **Unnecessary persistence**: Only alerts need persistence, not events or behavior (already done).
- **New query language**: Out of scope. Simple filtered queries sufficient.

---

## 9. Phase 5.4 Candidate Definition

```text
PHASE 5.4
Name: Persistent Alert Storage with Timeline Queries

Problem:
  Alerts exist only in-memory. On restart, all alert history is lost.
  Analysts cannot perform historical investigation, trend analysis, or
  compliance auditing.

Why now:
  - Phase 5.3 established investigation context service
  - Phase 5.2 established annotation persistence pattern
  - Phase 5.1.8 established behavior persistence pattern
  - Prerequisite for Phase 7 dashboard
  - Low complexity, high value

Analyst value:
  - Historical investigation (what alerts fired last week?)
  - Trend analysis (is alert volume increasing?)
  - Compliance auditing (audit trail)
  - Incident review (alert timeline during incident)

Security value:
  - Enables forensic analysis
  - Supports compliance requirements
  - Improves incident response time
  - Provides audit trail

Existing components reused:
  - SQLiteAdapter storage infrastructure
  - Alert model (already exists)
  - AlertQueue filtering/sorting logic
  - EntityCorrelationService for entity-key computation
  - IncidentService for incident association
  - DI container for wiring

New components potentially required:
  - AlertPersistence (SQLite-backed, follows EntityBehaviorPersistence pattern)
  - AlertRepository (repository pattern)
  - AlertTimelineQueryService (timeline queries, read-only)
  - Configuration for persistence (enabled/disabled, db_path, max_alerts)

Boundaries:
  - Bounded storage: max 100,000 alerts (configurable)
  - LRU eviction: oldest alerts evicted when at capacity
  - Read-only queries: no modification of alert state
  - Replay-safe: isolated storage per replay run
  - Decision-neutral: persistence does not affect detection

Risks:
  - Storage corruption: graceful degradation (load empty state)
  - Performance: bounded queries, indexed by created_at
  - Complexity: low (follows existing patterns)
  - Scope creep: bounded to alert storage only, no event store

Why alternatives were rejected:
  - Cross-entity correlation: High complexity, Phase 6 scope
  - Entity timeline view: Requires persistent alerts first
  - Alert search: Requires persistent alerts first
  - IOC enrichment: Low value, in-memory sufficient
  - Dashboard: Phase 7 scope
```

---

## 10. Minimum Architecture for Implementation Gate

### Minimum API/Interface

```python
class AlertPersistence:
    """SQLite-backed persistence for Alert objects."""
    
    def __init__(self, db_path: str | Path, max_alerts: int = 100_000) -> None: ...
    def initialize(self) -> None: ...
    def save_alert(self, alert: Alert) -> bool: ...
    def load_alert(self, alert_id: UUID) -> Alert | None: ...
    def list_alerts(self, limit: int = 100) -> list[Alert]: ...
    def list_alerts_by_entity(self, entity_key: str, limit: int = 50) -> list[Alert]: ...
    def list_alerts_by_incident(self, incident_id: UUID, limit: int = 100) -> list[Alert]: ...
    def get_timeline(self, entity_type: str, entity_id: str, 
                     start_time: datetime, end_time: datetime, 
                     limit: int = 100) -> list[Alert]: ...
    def close(self) -> None: ...

class AlertTimelineQueryService:
    """Read-only query service for alert timeline."""
    
    def __init__(self, persistence: AlertPersistence) -> None: ...
    
    def get_alert_timeline(
        self,
        entity_type: str,
        entity_id: str,
        start_time: datetime,
        end_time: datetime,
        limit: int = 100,
    ) -> list[Alert]: ...
    
    def get_alert_count(self, entity_type: str, entity_id: str,
                        start_time: datetime, end_time: datetime) -> int: ...
```

### Minimum Data Model

```python
# No new models required. Reuses existing Alert model.
# Storage schema:
# CREATE TABLE alerts (
#     alert_id TEXT PRIMARY KEY,
#     payload TEXT NOT NULL,
#     created_at TEXT NOT NULL,
#     entity_key TEXT,  # for indexing
#     incident_id TEXT  # for indexing
# );
# CREATE INDEX idx_alerts_created_at ON alerts(created_at DESC);
# CREATE INDEX idx_alerts_entity ON alerts(entity_key, created_at DESC);
# CREATE INDEX idx_alerts_incident ON alerts(incident_id, created_at DESC);
```

### Source Dependencies

- `SQLiteAdapter` (existing)
- `Alert` model (existing)
- `EntityCorrelationService` (existing, for entity-key computation)
- `IncidentService` (existing, for incident association)

### Read/Write Behavior

- **Write**: AlertPersistence saves alerts on enqueue (optional, can be disabled)
- **Read**: AlertTimelineQueryService provides read-only timeline queries
- **Bounded**: Max 100,000 alerts, LRU eviction of oldest
- **Atomic**: Save operations are atomic (SQLite transactions)

### State Requirements

- **Persistent**: Alert storage survives restart
- **Bounded**: LRU eviction prevents unbounded growth
- **Isolated**: Replay uses isolated storage (no leakage)

### Bounds

- Max alerts: 100,000 (configurable)
- Timeline query limit: 100 (configurable)
- Entity query limit: 50 (configurable)

### Failure Semantics

- **Storage failure**: Log warning, continue without persistence
- **Corrupted database**: Load empty state, log warning
- **Query failure**: Return empty list, log warning

### Security Boundaries

- **Read-only queries**: No modification of alert state
- **Bounded inputs**: All query parameters validated and bounded
- **No injection**: Parameterized SQL queries
- **Decision-neutral**: Persistence does not affect detection

### Test Strategy

1. **Unit tests**: AlertPersistence save/load/list operations
2. **Integration tests**: AlertQueue + AlertPersistence wiring
3. **Boundary tests**: Max alerts, LRU eviction, timeline query bounds
4. **Replay tests**: Isolated storage per replay run
5. **Failure tests**: Storage failure, corrupted database
6. **Concurrency tests**: Thread-safe save/load operations

---

## 11. Risks and Failure Modes

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Storage corruption | Low | Medium | Graceful degradation, load empty state |
| Performance degradation | Low | Medium | Bounded queries, indexed columns |
| Scope creep | Medium | Low | Clear boundaries, reject event store |
| Replay contamination | Low | Medium | Isolated storage per replay run |
| Memory pressure | Low | Low | LRU eviction, bounded storage |

---

## 12. Scope Boundaries

### In Scope
- Persistent alert storage (SQLite-backed)
- Bounded storage with LRU eviction
- Timeline queries (alerts for entity within time range)
- Entity-specific alert queries
- Incident-specific alert queries
- Configuration for persistence (enabled/disabled)
- Replay isolation

### Out of Scope
- Event persistence (raw telemetry)
- Cross-entity correlation queries
- Full-text search
- Alert modification/deletion
- Alert deduplication persistence
- Dashboard/UI
- External feed integration
- ML/anomaly detection

---

## 13. Recommendation

**RECOMMENDATION: PROCEED TO ARCHITECTURE GATE**

Phase 5.4 (Persistent Alert Storage) is:
- **High value**: Enables historical investigation, trend analysis, compliance auditing
- **Low complexity**: Reuses existing SQLite infrastructure, follows established patterns
- **Well-bounded**: Max 100,000 alerts, LRU eviction, read-only queries
- **Roadmap-aligned**: Completes Phase 5, enables Phase 7
- **Low risk**: No new query language, no graph database, no distributed infrastructure

**Next step**: Architecture gate review, then implementation in Phase 5.4.1.

---

## 14. Updated Forward-Only Roadmap

```text
5.3 ✅ CLOSED — Entity Investigation Context
  ↓
5.4 🔬 SELECTED: Persistent Alert Storage with Timeline Queries
  ↓
5.5+ 🔭 RESEARCH-DRIVEN (timeline view, search, trends)
  ↓
Phase 7 — Dashboard / Investigation Workflow
  ↓
Phase 8 — Automation
  ↓
Final Security / Production Hardening
```

---

## STOP CONDITION

**RESEARCH ONLY.**

Do not implement Phase 5.4 until the research report has been reviewed and explicitly approved.

## Related Documents

- [[Architecture]]
- [[PHASE_5.4_ARCHITECTURE_GATE]]
- [[PHASE_5.4_FINAL_ARCHITECTURE_GATE]]
- [[CURRENT_STATE]]
