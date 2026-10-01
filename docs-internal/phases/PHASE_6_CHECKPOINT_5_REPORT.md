# Phase 6 Checkpoint 5 — Final Architecture & Implementation Plan

**Date**: 2026-09-07
**Phase**: 6 — ATT&CK-Enriched Correlation / Investigation
**Status**: ARCHITECTURE & IMPLEMENTATION-PLANNING ONLY — NO IMPLEMENTATION
**Predecessor**: CP3.1 (ATT&CK Mapping & Evidence Gate — authoritative semantic contract)
**Correction pass**: CP5 FINAL — architecture audit + implementation plan. No code changes.

---

## Executive Summary

This checkpoint produces the final implementation architecture for Phase 6. All work is **planning only** — no production code, YAML, dependencies, or tests are modified. The architecture is grounded in actual code inspection of the current codebase (2040 tests passing, Phase 5.5 accepted).

**Core principle**: ATT&CK provides semantic context; ArgusProwl provides environmental evidence. The system must never conflate these two sources, and must never assert "confirmed attack" from evidence that only supports "observed behavior consistent with a technique."

---

## TODO 1 — Re-Audit Current Architecture

### 1.1 Alert Model

**Source**: `app/models/alert.py`

| Attribute | Current State | Phase 6 Change |
|-----------|--------------|----------------|
| `alert_id: UUID` | Present | No change |
| `title: str` | Present | No change |
| `description: str` | Present | No change |
| `severity: Severity` | Present | **MUST NOT change** — ATT&CK must not influence severity |
| `source: str` | rule_id | No change |
| `metadata: dict[str, object]` | Contains `rule_id`, `event_id`, `result_id`, `confidence`, `evidence` | **Will receive `attck_observations`** (optional, absent when enrichment unavailable) |
| `entity_context: dict[str, Any] \| None` | Contains `host`, `process_name`, `dst_ip`, etc. | No change |
| `schema_version: int = 2` | Current version | **Will become 3** to signal ATT&CK field addition |
| `incident_id: UUID \| None` | Present | No change |

**Why change is necessary**: Alert is the primary analyst-facing object. ATT&CK enrichment must be attached without modifying detection-critical fields (severity, confidence, priority).

### 1.2 DetectionResult Model

**Source**: `app/models/detection_result.py`

| Attribute | Current State | Phase 6 Change |
|-----------|--------------|----------------|
| `rule_id: str` | Present | No change |
| `matched: bool` | Present | **MUST NOT change** — ATT&CK must not influence detection |
| `confidence: float` | Present | **MUST NOT change** — ATT&CK must not influence confidence |
| `evidence: list[dict[str, object]]` | Present | No change |
| `metadata: dict[str, object]` | Arbitrary bounded context | **Will receive `attck_observations`** (optional) |
| `schema_version: int = 1` | Current version | **Will become 2** |

**Why change is necessary**: DetectionResult is the source of truth for what was detected. ATT&CK enrichment must be derivable from DetectionResult without modifying the detection pipeline.

### 1.3 DetectionRule / RuleDefinition

**Source**: `app/detection/contract/rule.py`, `app/detection/rule_loader.py`

| Attribute | Current State | Phase 6 Change |
|-----------|--------------|----------------|
| `tactic: str \| None` | Present on both | No change |
| `technique: str \| None` | Present on both | No change |
| `subtechnique: str \| None` | Present on DetectionRule, NOT on RuleDefinition | **RuleDefinition will gain `subtechnique`** to support sub-technique mappings |
| `metadata.mitre_attack` in YAML | Present but NOT parsed by loader | **Will remain unused by loader** — mapping registry is separate |

**Why change is necessary**: RuleDefinition needs subtechnique field to support the approved mapping contract. YAML `metadata.mitre_attack` remains candidate/reference only — not authoritative.

### 1.4 Rule Loader / YAML Parsing

**Source**: `app/detection/rule_loader.py`

- Parses: `rule_id`, `detector`, `enabled`, `parameters`, `confidence`, `version`, `tactic`, `technique`
- Does NOT parse: `metadata.mitre_attack`, `subtechnique`
- **Phase 6 change**: Add `subtechnique` parsing from YAML top-level key

**Why change is necessary**: Sub-technique mappings (e.g., T1071.001) require the loader to extract this field.

### 1.5 DecisionEngine

**Source**: `app/decision_engine/decision_engine.py`

| Attribute | Current State | Phase 6 Change |
|-----------|--------------|----------------|
| Transforms DetectionResult → Alert | Yes | **No change to transformation logic** |
| Applies deduplication | Yes | **MUST NOT change** |
| Applies severity normalization | Yes | **MUST NOT change** |
| ATT&CK enrichment | Not present | **Will NOT be added here** — enrichment is post-decision |

**Why no change**: DecisionEngine must remain pure detection-to-alert logic. ATT&CK enrichment is a separate post-decision step.

### 1.6 AlertManager

**Source**: `app/alerting/alert_manager.py`

- Dispatches alerts to providers (Console, JSON, Webhooks)
- Enqueues to AlertQueue
- Persists to AlertPersistence
- **Phase 6 change**: Will call ATT&CK enrichment after DecisionEngine produces Alert, before dispatch

**Why change is necessary**: Enrichment must happen after alert creation but before analyst-facing output.

### 1.7 AlertQueue

**Source**: `app/lifecycle/queue.py`

- Bounded in-memory queue (max_size=10,000)
- Supports: `enqueue`, `get`, `list`, `acknowledge`, `close`, `list_by_entity`, `list_by_incident`
- **Phase 6 change**: No schema change — ATT&CK data is in Alert.metadata, already persisted

**Why no change**: Queue stores Alert objects; ATT&CK enrichment is part of Alert.metadata.

### 1.8 AlertPersistence

**Source**: `app/alerting/alert_persistence.py`

- SQLite-backed persistence
- Schema version tracking
- Bounded retention (max_alerts=10,000)
- **Phase 6 change**: Schema version will increment; ATT&CK observations stored in existing `payload` JSON column

**Why no change**: Existing `payload` column stores Alert.to_dict(); ATT&CK data is part of Alert.metadata.

### 1.9 AlertSearchService

**Source**: `app/services/alert_search_service.py`

- Unified search across queue + persistence
- Pipeline: bounded source retrieval → filters → merge/deduplicate → sort → limit
- Current filters: `limit`, `min_priority`, `min_severity`, `rule_id`, `host`, `lifecycle_state`, `entity_key`, `incident_id`
- **Phase 6 change**: Add ATT&CK filters: `technique_id`, `subtechnique_id`, `mapping_type`, `tactic`

**Why change is necessary**: Analysts need to search by ATT&CK technique.

### 1.10 EntityCorrelationService

**Source**: `app/correlation/entity_correlation_service.py`

- Groups alerts by entity key (host:process, host:dst_ip, host, dst_ip, unknown)
- **Phase 6 change**: No change — entity correlation is independent of ATT&CK

**Why no change**: Entity correlation is based on network/process identity, not ATT&CK semantics.

### 1.11 IncidentService

**Source**: `app/incident/incident_service.py`

- Entity-centric incident management
- Derives severity from alerts
- **Phase 6 change**: Will derive ATT&CK observations from associated alerts (not independent persistence)

**Why change is necessary**: Incidents should reflect ATT&CK observations from their alerts, not maintain separate ATT&CK state.

### 1.12 InvestigationContextService

**Source**: `app/services/investigation_context_service.py`

- Aggregates evidence from alerts, behavior, annotations, incidents
- Returns EntityInvestigationContext with per-source status
- **Phase 6 change**: Will add ATT&CK observations to context (separate from alerts)

**Why change is necessary**: Analysts need ATT&CK context in investigation view.

### 1.13 Existing Correlation Primitives

| Component | Source | Phase 6 Change |
|-----------|--------|----------------|
| CrossDetectorCorrelator | `app/detection/cross_detector_correlator.py` | No change — correlation is evidence-based, not ATT&CK-based |
| EndpointCorrelator | `app/correlation/correlator.py` | No change — correlation is process-network based |
| EventCountCorrelator | `app/detection/detectors/event_count_correlation.py` | No change — correlation is event-count based |
| CardinalityCorrelator | `app/detection/detectors/cardinality_correlation.py` | No change |
| OrderedSequenceCorrelator | `app/detection/detectors/ordered_sequence_correlation.py` | No change |

**Why no change**: Existing correlation primitives are evidence-based. ATT&CK relationships are semantic navigation, not evidence of causality.

### 1.14 Existing Detector Implementations

| Detector | Evidence Fields | Approved Mapping | Phase 6 Change |
|----------|----------------|------------------|----------------|
| port_scan | unique_dst_ports, connection_rate | T1046 DIRECT | No change |
| vertical_scan | unique_dst_ports, unique_dst_ips, connection_rate | T1046 DIRECT | No change |
| horizontal_scan | unique_dst_ips, connection_rate | T1046 DIRECT (implied) | No change |
| syn_scan | syn_count, syn_ratio, failure_ratio | T1046 SUPPORTED, T1498 SUPPORTED | No change |
| connection_flood | connection_count, connection_rate | T1498 DIRECT | No change |
| failed_connections | failed_connections, failure_ratio | T1110 SUPPORTED | No change |
| beaconing_detector | periodicity, interval, count | T1071 SUPPORTED | No change |
| long_connection | max_duration, total_bytes | T1041 SUPPORTED, T1071 SUPPORTED | No change |
| event_count_correlation | generic | NONE (unless auth_failed config) | No change |
| first_seen_host_process | generic | NONE | No change |
| first_seen_src_dst | generic | NONE | No change |

**Why no change**: Detectors produce evidence; ATT&CK enrichment is a separate post-detection step.

### 1.15 Application Dependency Injection

**Source**: `app/dependency_injection/container.py`

- Singleton/transient registration
- **Phase 6 change**: Register new ATT&CK services (AttckKnowledgeService, AttckMappingRegistry, AttckEnrichmentService)

**Why change is necessary**: New services need DI registration for injection.

### 1.16 Configuration

**Source**: `app/models/configuration.py`, `config/default.yaml`

- No ATT&CK configuration sections
- **Phase 6 change**: Add `attck` configuration section

**Why change is necessary**: ATT&CK service needs configuration (snapshot path, enabled flag, etc.).

### 1.17 Replay Infrastructure

**Source**: `app/replay/replay_engine.py`

- Uses production pipeline
- **Phase 6 change**: Replay will use current ATT&CK snapshot (not pinned) — deterministic because ATT&CK enrichment is post-decision and uses approved mappings

**Why change is necessary**: Replay must remain semantically equivalent to live processing.

### 1.18 Existing Persistence/Versioning Conventions

- Alert schema_version: 2 → 3
- DetectionResult schema_version: 1 → 2
- RuleDefinition gains subtechnique field
- No new database tables — ATT&CK data stored in Alert.metadata JSON

---

## TODO 2 — Lock the Phase 6 Scope

### Required Phase 6

1. **ATT&CK Knowledge Layer**: Import and manage versioned local STIX 2.1 snapshot
2. **Approved Mapping Registry**: Versioned, explicit mapping from rules to techniques
3. **Alert ATT&CK Enrichment**: Post-decision enrichment of Alert with AttckObservation
4. **ATT&CK Search Filters**: Extend AlertSearchService with technique/tactic/mapping_type filters
5. **Investigation Context Integration**: Add ATT&CK observations to EntityInvestigationContext
6. **Incident-Level ATT&CK Summaries**: Derive from associated alerts
7. **Failure/Degradation Semantics**: Graceful degradation when ATT&CK unavailable

### Optional / Deferred

- ATT&CK relationship navigation (parent/child technique traversal)
- Observed technique sequence generation (requires correlation engine changes)
- Cross-entity investigation pivots via ATT&CK
- Temporal correlation of ATT&CK observations
- ATT&CK knowledge version comparison/diffing
- Multi-version ATT&CK snapshot support

### Rejected

- ML anomaly detection
- LLM-generated conclusions
- Autonomous attribution
- Graph database
- Custom ATT&CK replacement
- Automatic remediation
- Severity manipulation via ATT&CK
- Suppression/whitelisting via ATT&CK
- Full case-management system
- Distributed event store
- RBAC redesign
- Independent ATT&CK persistence (derive from alerts)

---

## TODO 3 — Design the ATT&CK Knowledge Layer

### Architecture

```
Official ATT&CK STIX 2.1
        ↓
Import / Validation
        ↓
Versioned Local Snapshot (JSON)
        ↓
Validated Read-Only Knowledge Layer
        ↓
ArgusProwl Enrichment
```

### Minimum ATT&CK Objects and Fields

| Object | Fields | Justification |
|--------|--------|---------------|
| **Technique** | `technique_id`, `name`, `description`, `tactic`, `external_id` | Core identity and semantic context for enrichment |
| **Tactic** | `tactic_id`, `name`, `description` | High-level categorization for search/filter |
| **Sub-technique** | `subtechnique_id`, `parent_technique_id`, `name`, `description` | Granularity when needed (e.g., T1071.001) |

### Fields NOT Needed in Phase 6

| Field | Reason for Exclusion |
|-------|---------------------|
| Full STIX object graph | Overkill for enrichment; we only need technique/tactic identity |
| Relationship metadata (except parent-child) | Phase 6 doesn't implement relationship navigation |
| Deprecated/revoked status | Not needed for enrichment; unknown IDs handled gracefully |
| Mitigation/Countermeasure references | Out of scope for Phase 6 |
| Data sources/components | Not needed for enrichment |
| Permission/license metadata | Not needed for enrichment |

### Requirements Met

| Requirement | How Met |
|-------------|---------|
| Deterministic lookups | Hash map by technique_id |
| Offline operation after import | Local JSON snapshot |
| Version awareness | Snapshot includes ATT&CK version string |
| Reproducible enrichment | Same snapshot + same mapping → same observation |
| Bounded storage | Only technique/tactic objects, not full STIX graph |
| Safe failure | Unknown IDs return None, not exception |
| Previous-known-good snapshot | Atomic swap on import |

---

## TODO 4 — Design Snapshot / Import Semantics

### Source

- Official MITRE ATT&CK STIX 2.1 JSON export
- Downloaded manually or via optional bootstrap script (not required at runtime)

### Import Boundary

- Import is a **separate operation** from detection pipeline
- Import produces a versioned snapshot file
- Runtime uses the snapshot file, never the raw STIX

### Validation

- Schema validation: Must be valid STIX 2.1 JSON
- Integrity check: SHA-256 of imported file stored with snapshot
- Completeness check: Required objects (techniques, tactics) present

### Version Extraction

- Extracted from STIX bundle `id` or `version` field
- Stored in snapshot metadata

### Snapshot Identity

- Filename: `attck_snapshot_v{version}.json`
- Metadata file: `attck_snapshot_v{version}.meta.json` containing:
  - `version`: ATT&CK version string
  - `imported_at`: ISO timestamp
  - `sha256`: Checksum of snapshot file
  - `object_count`: Number of techniques/tactics imported

### Atomic Update Behavior

- Write to temporary file
- Validate
- Atomic rename to active snapshot path
- Previous snapshot retained as `previous`

### Rollback / Previous-Known-Good

- Keep last valid snapshot as `previous`
- On corruption detection, fall back to `previous`
- Log warning on fallback

### Corruption Handling

- On startup, validate current snapshot
- If corrupt, try previous
- If both corrupt, start with EMPTY status

### Incomplete Dataset Handling

- Import fails validation if required objects missing
- Log error, retain previous snapshot

### Unavailable Knowledge Behavior

- Status: `UNAVAILABLE`
- Enrichment returns empty observations
- Detection continues normally

### Concurrency Behavior

- Read-only after import
- Multiple readers, single writer (import)
- Thread-safe via read lock

### Startup Behavior

- Load snapshot if present
- If absent, start with EMPTY status
- Log warning if snapshot missing

### Storage Bounds

- Bounded by design: only technique/tactic objects
- Estimated size: < 1 MB for current ATT&CK enterprise matrix

### Status Model

```python
class AttckKnowledgeStatus(str, Enum):
    AVAILABLE = "AVAILABLE"      # Snapshot loaded and valid
    EMPTY = "EMPTY"              # No snapshot present
    DEGRADED = "DEGRADED"        # Snapshot corrupt, using previous
    UNAVAILABLE = "UNAVAILABLE" # Cannot load any snapshot
```

**Justification**: Mirrors existing AlertPersistenceStatus pattern. Each state has clear semantic meaning for operators.

---

## TODO 5 — Design the Mapping Registry

### Semantic Model

```python
@dataclass(frozen=True, slots=True)
class AttckMapping:
    rule_id: str
    technique_id: str
    subtechnique_id: str | None
    mapping_type: AttckMappingType
    source: str  # "rule_yaml" or "explicit_config"
    attck_version: str | None  # Version relationship
```

### Registry Key

- `(rule_id, technique_id)` — deterministic lookup

### Validation Requirements

- technique_id must match ATT&CK pattern: `T\d{4}` or `T\d{4}\.\d{3}`
- mapping_type must be valid enum value
- rule_id must exist in loaded rules

### Unknown-Rule Behavior

- Return None (no mapping)
- Log warning at debug level

### Approved Mappings (from CP3.1)

| Rule ID | Technique ID | Sub-technique | Mapping Type | Source |
|---------|--------------|---------------|--------------|--------|
| port_scan | T1046 | — | DIRECT | rule_yaml |
| vertical_scan | T1046 | — | DIRECT | rule_yaml |
| horizontal_scan | T1046 | — | DIRECT | rule_yaml |
| syn_scan | T1046 | — | SUPPORTED | rule_yaml |
| syn_scan | T1498 | — | SUPPORTED | rule_yaml |
| connection_flood | T1498 | — | DIRECT | rule_yaml |
| failed_connections | T1110 | — | SUPPORTED | rule_yaml |
| beaconing_detector | T1071 | — | SUPPORTED | rule_yaml |
| long_connection | T1041 | — | SUPPORTED | rule_yaml |
| long_connection | T1071 | — | SUPPORTED | rule_yaml |
| event_count_correlation | T1110 | — | SUPPORTED | rule_yaml (ONLY when auth_failed filter) |
| first_seen_host_process | — | — | NONE | explicit_config |
| first_seen_src_dst | — | — | NONE | explicit_config |
| connection_flood | T1499 | — | NONE | explicit_config |

### Candidate — Not Approved

| Rule ID | Proposed Mapping | Reason for Rejection |
|---------|-----------------|---------------------|
| event_count_correlation | T1110 (generic) | Generic correlation primitive, not specific to auth_failed |
| correlation_detector | T1078 | Correlation is process-network, not Valid Accounts |
| cardinality_correlation | T1046 | Cardinality is statistical, not service discovery |
| ordered_sequence | T1071 | Sequence is temporal, not protocol-specific |

### Registry Behavior

- Load from YAML rule metadata (tactic, technique, subtechnique fields)
- Apply explicit config overrides
- Validate against ATT&CK knowledge layer
- Deterministic lookup by (rule_id, technique_id)

---

## TODO 6 — Define AttckObservation Precisely

### Minimal Immutable Model

```python
@dataclass(frozen=True, slots=True)
class AttckObservation:
    technique_id: str
    subtechnique_id: str | None
    mapping_type: AttckMappingType
    attck_version: str
    source_rule_id: str
    source_detection_result_id: UUID
    evidence_reference: str  # Reference to evidence in DetectionResult
    entity_reference: str | None  # Optional entity context reference
    timestamp: datetime
```

### Field Justification

| Field | Necessary | Reason |
|-------|-----------|--------|
| `technique_id` | Yes | Core identity |
| `subtechnique_id` | Yes | Granularity when present |
| `mapping_type` | Yes | Critical semantic distinction (DIRECT vs SUPPORTED) |
| `attck_version` | Yes | Reproducibility |
| `source_rule_id` | Yes | Traceability |
| `source_detection_result_id` | Yes | Traceability to source evidence |
| `evidence_reference` | Yes | Traceability to specific evidence field |
| `entity_reference` | Optional | Context for investigation |
| `timestamp` | Yes | Temporal ordering |

### Semantic Separation

```
Observed Technique
    = DIRECT observations

Supporting Technique Evidence
    = SUPPORTED observations

Context Only
    = CONTEXTUAL observations
```

These are **not** collapsed into a single list. Each has distinct semantics.

---

## TODO 7 — Define Enrichment Boundary

### Locked Pipeline

```
Detection
    ↓
DetectionResult
    ↓
DecisionEngine
    ↓
Alert
    ↓
ATT&CK Enrichment  ← BOUNDARY
    ↓
Enriched Alert
    ↓
AlertQueue / Persistence
    ↓
Analyst Systems
```

### Enrichment MUST NOT Influence

- Detection
- Detection confidence
- Severity
- Priority
- Deduplication
- Fingerprinting
- Lifecycle
- Incident creation
- Suppression
- Remediation

### Exact Data Flow

```
DetectionResult
    ↓
DecisionEngine.process_detection_result()
    ↓
Alert (un-enriched)
    ↓
AttckEnrichmentService.enrich(alert, detection_result, rule_definition)
    ↓
AttckObservation (if mapping exists)
    ↓
Alert.metadata["attck_observations"] = [AttckObservation.to_dict(), ...]
    ↓
Enriched Alert → AlertQueue → Persistence → Search → Investigation
```

### Why Post-Decision

- DecisionEngine must remain pure detection logic
- ATT&CK enrichment is semantic context, not detection evidence
- Post-decision enrichment preserves existing invariants

---

## TODO 8 — Design ATT&CK Search Integration

### Existing Pipeline (Phase 5.5)

```
bounded source retrieval
    ↓
apply filters
    ↓
merge / deduplicate
    ↓
resolve conflicts
    ↓
deterministic sort
    ↓
final caller limit
```

### New Filters

| Filter | Type | Analyst Value |
|--------|------|---------------|
| `technique_id` | str | High — primary search dimension |
| `subtechnique_id` | str | Medium — granularity when needed |
| `mapping_type` | AttckMappingType | High — distinguish DIRECT vs SUPPORTED |
| `tactic` | str | Medium — high-level categorization |

### Filter Implementation

- Add to `filter_alerts()` in `app/lifecycle/filtering.py`
- Extract from `Alert.metadata["attck_observations"]`
- AND semantics with existing filters

### Search Behavior

- Remains bounded (same limit semantics)
- Remains deterministic
- Read-only
- Safe under unavailable/degraded ATT&CK (filter simply matches nothing)
- Compatible with queue + persistence behavior

---

## TODO 9 — Design Investigation Context Integration

### Existing Service

`InvestigationContextService.get_investigation_context(entity_type, entity_id)` returns `EntityInvestigationContext`.

### Changes

Add to `EntityInvestigationContext`:

```python
@dataclass(frozen=True, slots=True)
class EntityInvestigationContext:
    # ... existing fields ...
    attck_observations: tuple[AttckObservationSummary, ...] = field(default_factory=tuple)
    attck_status: AttckKnowledgeStatus = AttckKnowledgeStatus.UNAVAILABLE
```

### Semantic Separation Preserved

```
observed_techniques = [o for o in observations if o.mapping_type == DIRECT]
supporting_techniques = [o for o in observations if o.mapping_type == SUPPORTED]
contextual_techniques = [o for o in observations if o.mapping_type == CONTEXTUAL]
```

### Behavior When ATT&CK Unavailable

- `attck_observations` = empty tuple
- `attck_status` = UNAVAILABLE
- Existing context fields remain usable
- Analyst sees "ATT&CK knowledge unavailable" status

---

## TODO 10 — Design Incident-Level ATT&CK Summaries

### Approach

Derive from associated alerts, not independent persistence.

### Incident Model Change

Add to `Incident`:

```python
@dataclass(frozen=True, slots=True)
class Incident:
    # ... existing fields ...
    attck_observations: tuple[AttckObservationSummary, ...] = field(default_factory=tuple)
    attck_version: str | None = None
```

### Derivation Logic

```python
def derive_attck_observations(alerts: Sequence[Alert]) -> tuple[AttckObservationSummary, ...]:
    observations = []
    for alert in alerts:
        if "attck_observations" in alert.metadata:
            observations.extend(alert.metadata["attck_observations"])
    # Deduplicate by (technique_id, mapping_type)
    # Sort by timestamp
    return deduplicated_sorted
```

### Properties

- Deterministic ordering (by timestamp, then technique_id)
- Deduplication by (technique_id, mapping_type)
- Bounded (same as alert count)
- Mixed-version behavior: use latest version for display, preserve original in data

---

## TODO 11 — Design Correlation Semantics

### Existing Primitives

- EventCount: threshold-based correlation
- Cardinality: statistical correlation
- OrderedSequence: temporal sequence correlation
- CrossDetector: multi-detector correlation
- EndpointCorrelator: process-network correlation

### Phase 6 Changes

**None to correlation primitives.** ATT&CK relationships are semantic navigation, not evidence of causality.

### What ATT&CK Does NOT Do

- Infer "attacker performed both techniques" from ATT&CK relationship
- Infer attack chains solely from ATT&CK relationships
- Label sequences as "Confirmed attack chain"

### What ATT&CK Does Do

- Provide semantic context for observed sequences
- Allow navigation from technique to related techniques
- Preserve mapping_type in sequences (SUPPORTED remains visibly marked)

### Sequence Labeling

- "Observed sequence" — acceptable when preserving mapping_type
- "Attack chain" — NEVER
- "Confirmed technique chain" — NEVER
- "Confirmed compromise" — NEVER

---

## TODO 12 — Define Entity and Temporal Boundaries

### Allowed Join Keys

| Key | Source | Justification |
|-----|--------|---------------|
| `src_ip` | NormalizedEvent | Network identity |
| `dst_ip` | NormalizedEvent | Network identity |
| `hostname` | NormalizedEvent | Host identity |
| `username` | NormalizedEvent | User identity |
| `process_name` | NormalizedEvent | Process identity |
| `entity_key` | EntityCorrelationService | Canonical entity key |
| `incident_id` | IncidentService | Incident association |
| `time_window` | TemporalEngine | Bounded temporal window |

### Prohibited Joins

| Join | Reason for Prohibition |
|------|------------------------|
| Same src_ip → same attack across unrelated hosts | Too broad, creates false correlations |
| ATT&CK relationship → causal link | Semantic navigation, not evidence |
| Same technique → same attacker | Technique is behavioral, not identity |

### Existing Canonical Entity Semantics

Reuse `EntityCorrelationService.compute_entity_key()`:
1. `host + process_name` → `"host:process"`
2. `host + dst_ip` → `"host:dst_ip"`
3. `host` alone → `"host:*"`
4. `dst_ip` alone → `"*:dst_ip"`
5. Fallback → `"unknown:{alert_id}"`

---

## TODO 13 — Define Failure and Degradation Semantics

### AttckKnowledgeService

| Status | Condition | Behavior |
|--------|-----------|----------|
| AVAILABLE | Snapshot loaded and valid | Enrichment proceeds normally |
| EMPTY | No snapshot present | Enrichment returns empty observations |
| DEGRADED | Current snapshot corrupt, using previous | Enrichment proceeds with previous snapshot |
| UNAVAILABLE | Cannot load any snapshot | Enrichment returns empty observations |

### AttckMappingRegistry

| Status | Condition | Behavior |
|--------|-----------|----------|
| AVAILABLE | Registry loaded | Mappings available |
| EMPTY | No mappings configured | All rules return NONE |
| UNAVAILABLE | Registry corrupt | All rules return NONE, log error |

### AttckEnrichmentService

| Status | Condition | Behavior |
|--------|-----------|----------|
| AVAILABLE | Knowledge + mapping available | Enrichment proceeds |
| DEGRADED | Knowledge available, mapping incomplete | Partial enrichment |
| UNAVAILABLE | Knowledge or mapping unavailable | No enrichment, alert unchanged |

### Critical Invariants

- **Alert generation NEVER fails** due to ATT&CK enrichment failure
- **Alert persistence NEVER fails** due to ATT&CK enrichment failure
- **Investigation context remains usable** when ATT&CK unavailable
- **Search remains usable** when ATT&CK unavailable (filters match nothing)
- **Replay remains deterministic** — uses current snapshot

---

## TODO 14 — Define Security Properties

### SQL Injection

- N/A — ATT&CK data stored in JSON, not SQL

### Unbounded Queries

- ATT&CK knowledge layer: bounded by design (only techniques/tactics)
- Search: existing bounds apply

### Unbounded ATT&CK Object Ingestion

- Bounded by STIX export size (< 1 MB estimated)
- Validation on import

### Malformed STIX Input

- Validation on import
- Reject invalid STIX
- Retain previous snapshot

### Oversized Fields

- technique_id: max 8 chars (TXXXX.XXX)
- name: max 256 chars
- description: max 4096 chars

### Path Traversal

- Snapshot path validated (no `..` components)
- Only JSON files allowed

### Unsafe Archive Extraction

- N/A — no archive extraction

### Remote Runtime Dependency

- N/A — offline operation after import

### Corrupted Local Knowledge

- Handled by DEGRADED status
- Fallback to previous snapshot

### Stale Knowledge

- Version tracking in metadata
- Operator notified on startup if snapshot > 30 days old

### Version Confusion

- Each observation stores attck_version
- Mixed versions handled by preserving original

### Cross-Tenant/Entity Leakage

- N/A — single-tenant architecture

### Information Disclosure Through Enrichment

- Enrichment data is part of Alert.metadata
- Same access controls as Alert data

### Deterministic Replay

- Replay uses current ATT&CK snapshot
- Same snapshot + same input → same enrichment

---

## TODO 15 — Define Persistence Strategy

### What Is Persisted

1. **ATT&CK knowledge snapshot**: Local JSON file, managed by AttckKnowledgeService
2. **Alert metadata**: ATT&CK observations stored in existing `Alert.metadata["attck_observations"]`

### What Is NOT Persisted

- Independent copy of every enrichment result
- Separate ATT&CK database
- Mapping registry state (derived from rules)

### AttckObservation Storage

- **Derived at read time** from Alert.metadata
- **Not cached** separately
- **Persisted with alerts** via Alert.metadata

### Rationale

- Smallest design preserving reproducibility
- No duplication of data
- Restart behavior: reload snapshot, re-enrich from persisted alerts if needed

---

## TODO 16 — Define Replay Semantics

### Current Behavior

- Replay uses production pipeline
- Semantic equivalence with live processing

### Phase 6 Behavior

- Replay uses **current ATT&CK snapshot**
- Same snapshot + same input → same enrichment
- Deterministic because:
  - ATT&CK knowledge is deterministic
  - Mapping registry is deterministic
  - Enrichment is deterministic

### Historical Reproducibility

- If snapshot changes, historical replay may produce different enrichment
- This is acceptable — enrichment is version-dependent
- Alert.metadata stores attck_version for traceability

### Minimal Metadata Needed

- `attck_version` in AttckObservation (already designed)
- No other changes needed

---

## TODO 17 — Define Public APIs

### AttckKnowledgeService

```python
class AttckKnowledgeService:
    def import_snapshot(self, stix_data: bytes, version: str) -> AttckSnapshotMetadata
    def get_technique(self, technique_id: str) -> AttckTechnique | None
    def get_tactic(self, tactic_id: str) -> AttckTactic | None
    def get_status(self) -> AttckKnowledgeStatus
    def get_version(self) -> str | None
```

### AttckMappingRegistry

```python
class AttckMappingRegistry:
    def register_mapping(self, mapping: AttckMapping) -> None
    def get_mappings(self, rule_id: str) -> list[AttckMapping]
    def get_mapping(self, rule_id: str, technique_id: str) -> AttckMapping | None
    def validate_technique_id(self, technique_id: str) -> bool
```

### AttckEnrichmentService

```python
class AttckEnrichmentService:
    def enrich(self, alert: Alert, detection_result: DetectionResult, rule_definition: RuleDefinition) -> Alert
    def get_observations(self, alert: Alert) -> list[AttckObservation]
```

### AlertSearchService (Extended)

```python
class AlertSearchService:
    def search(
        self,
        *,
        limit: int,
        min_priority: AlertPriority | None = None,
        min_severity: Severity | None = None,
        rule_id: str | None = None,
        host: str | None = None,
        lifecycle_state: AlertLifecycleState | None = None,
        entity_key: str | None = None,
        incident_id: str | None = None,
        technique_id: str | None = None,      # NEW
        subtechnique_id: str | None = None,    # NEW
        mapping_type: AttckMappingType | None = None,  # NEW
        tactic: str | None = None,             # NEW
    ) -> AlertSearchResult:
```

### InvestigationContextService (Extended)

```python
class InvestigationContextService:
    def get_investigation_context(
        self,
        entity_type: str,
        entity_id: str,
    ) -> EntityInvestigationContext:
        # Returns context with attck_observations field
```

---

## TODO 18 — Define Dependency Injection / Configuration

### DI Registration

```python
# In Application._register_services()
container.register_singleton(AttckKnowledgeService, AttckKnowledgeService)
container.register_singleton(AttckMappingRegistry, AttckMappingRegistry)
container.register_singleton(AttckEnrichmentService, AttckEnrichmentService)
```

### Service Lifetime

- All singleton (shared across application)

### Optional vs Required

- ATT&CK services are **optional**
- Core detection works without them
- Registered but may be None if disabled

### Configuration Keys

```yaml
attck:
  enabled: true
  snapshot_path: "data/attck_snapshot.json"
  previous_snapshot_path: "data/attck_snapshot_previous.json"
  auto_import: false  # Require manual import
```

### Default Behavior

- `enabled: true`
- If snapshot absent, start with EMPTY status
- Enrichment proceeds but returns empty observations

### Startup Behavior

- Load snapshot if present
- Validate
- Log status

### Disabled Behavior

- `enabled: false` → services not registered
- Enrichment skipped
- Core detection unaffected

### Snapshot Location

- Configurable via `attck.snapshot_path`
- Default: `data/attck_snapshot.json`

### Update Behavior

- Manual import via API or CLI
- Atomic swap on import
- Previous retained

---

## TODO 19 — Define Testing Strategy

### Knowledge Layer Tests

- [ ] Valid STIX import
- [ ] Malformed STIX rejection
- [ ] Missing objects handling
- [ ] Version extraction
- [ ] Atomic update
- [ ] Rollback to previous
- [ ] Unavailable snapshot
- [ ] Stale snapshot warning
- [ ] Deterministic lookup

### Mapping Tests

- [ ] Approved mappings loaded correctly
- [ ] Rejected mappings not loaded
- [ ] Unknown rules return None
- [ ] Rule-specific mappings
- [ ] mapping_type preservation

### Enrichment Tests

- [ ] Matched detection → observation created
- [ ] Unmatched detection → no observation
- [ ] DIRECT mapping → observation with DIRECT type
- [ ] SUPPORTED mapping → observation with SUPPORTED type
- [ ] CONTEXTUAL mapping → observation with CONTEXTUAL type
- [ ] NONE mapping → no observation
- [ ] Missing ATT&CK object → no observation
- [ ] Evidence traceability
- [ ] ATT&CK unavailable → no enrichment, alert unchanged

### Search Tests

- [ ] technique_id filter
- [ ] subtechnique_id filter
- [ ] mapping_type filter
- [ ] tactic filter
- [ ] Queue + persistence merge
- [ ] Deduplication
- [ ] Deterministic ordering
- [ ] Final limit semantics
- [ ] Degraded ATT&CK state

### Investigation Tests

- [ ] Entity context with ATT&CK
- [ ] Incident context with ATT&CK
- [ ] Technique separation (DIRECT vs SUPPORTED)
- [ ] Bounded results
- [ ] ATT&CK unavailable

### Security Tests

- [ ] Malformed external data
- [ ] Oversized inputs
- [ ] Path handling
- [ ] SQL safety (N/A — JSON storage)
- [ ] No DecisionEngine influence
- [ ] No severity/priority mutation

### Replay Tests

- [ ] Deterministic ATT&CK version behavior
- [ ] Same input → same enrichment
- [ ] Snapshot change → different enrichment (expected)

---

## TODO 20 — Identify Migration / Compatibility Risks

### Alert Immutability

- **Risk**: Low — Alert is frozen dataclass, new field added with default
- **Mitigation**: `attck_observations` defaults to empty tuple

### Alert Schema Compatibility

- **Risk**: Medium — schema_version changes from 2 to 3
- **Mitigation**: Existing alerts without attck_observations load correctly (field has default)

### Existing Persistence Schema

- **Risk**: Low — no new tables, data in existing JSON column
- **Mitigation**: Schema version tracking

### AlertSearchService Behavior

- **Risk**: Low — new filters are optional
- **Mitigation**: Backward compatible

### Lifecycle State

- **Risk**: None — no change

### Incident IDs

- **Risk**: None — no change

### Entity Keys

- **Risk**: None — no change

### Replay

- **Risk**: Low — uses current snapshot
- **Mitigation**: Deterministic with same snapshot

### DI Startup

- **Risk**: Medium — new services registered
- **Mitigation**: Optional registration, core services unaffected

### Configuration Defaults

- **Risk**: Low — new config section with defaults
- **Mitigation**: Backward compatible

### Existing 2040+ Test Expectations

- **Risk**: Medium — new fields may break assertions
- **Mitigation**: Careful test updates, preserve existing assertions

---

## TODO 21 — Final Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        OFFICIAL ATT&CK STIX 2.1                             │
│                                   ↓                                         │
│                        Import / Validation                                  │
│                                   ↓                                         │
│                        Versioned Local Snapshot                             │
│                        (attck_snapshot_v{version}.json)                     │
│                                   ↓                                         │
│                        Read-Only ATT&CK Knowledge Service                   │
│                        (AttckKnowledgeService)                              │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     APPROVED MAPPING REGISTRY                               │
│                     (AttckMappingRegistry)                                  │
│                                                                             │
│  Rule YAML (tactic, technique, subtechnique)                               │
│           ↓                                                                 │
│  RuleLoader parses → RuleDefinition                                        │
│           ↓                                                                 │
│  MappingRegistry registers (rule_id, technique_id, mapping_type)           │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                        LIVE DETECTION PIPELINE                              │
│                                                                             │
│  NormalizedEvent → FeatureExtractor → DetectionManager                     │
│                                      ↓                                      │
│                              DetectionResult (evidence, confidence)         │
│                                      ↓                                      │
│                              DecisionEngine                                │
│                                      ↓                                      │
│                                   Alert                                     │
│                                      ↓                                      │
│                        ATT&CK Enrichment (post-decision)                    │
│                        (AttckEnrichmentService)                             │
│                                      ↓                                      │
│                           Enriched Alert                                    │
│                           (metadata["attck_observations"])                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     ALERT QUEUE / PERSISTENCE                               │
│                                                                             │
│  AlertQueue (in-memory, bounded)                                           │
│  AlertPersistence (SQLite, bounded)                                        │
│                                                                             │
│  Both store Alert with attck_observations in metadata                       │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     ANALYST QUERY LAYER                                     │
│                                                                             │
│  AlertSearchService                                                         │
│      ↓                                                                      │
│  + technique_id filter                                                      │
│  + subtechnique_id filter                                                   │
│  + mapping_type filter                                                      │
│  + tactic filter                                                            │
│                                                                             │
│  InvestigationContextService                                                │
│      ↓                                                                      │
│  + attck_observations                                                       │
│  + attck_status                                                             │
│                                                                             │
│  IncidentService                                                            │
│      ↓                                                                      │
│  + derived attck_observations from alerts                                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     CORRELATION (EXISTING, UNCHANGED)                       │
│                                                                             │
│  EntityCorrelationService — entity-based grouping                          │
│  CrossDetectorCorrelator — multi-detector correlation                      │
│  TemporalEngine — temporal correlation                                     │
│                                                                             │
│  ATT&CK relationships = semantic navigation, NOT evidence of causality      │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     REPLAY (EXISTING, ENHANCED)                             │
│                                                                             │
│  ReplayEngine uses production pipeline                                     │
│  Uses current ATT&CK snapshot                                              │
│  Deterministic: same snapshot + same input → same enrichment               │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     CONFIGURATION                                           │
│                                                                             │
│  config/default.yaml: attck section                                        │
│  - enabled: true/false                                                      │
│  - snapshot_path: path to snapshot file                                     │
│  - auto_import: true/false                                                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## TODO 22 — Final Implementation Sequence

### Checkpoint 6.1 — ATT&CK Knowledge Model + Snapshot

**Objective**: Implement AttckKnowledgeService with snapshot import and read-only access.

**Files likely affected**:
- `app/attck/knowledge_service.py` (new)
- `app/attck/models.py` (new)
- `app/config/default.yaml` (add attck section)
- `app/models/configuration.py` (add AttckConfig)

**Dependencies**: None

**API changes**: New service, no existing API changes

**Data model changes**: New AttckTechnique, AttckTactic, AttckSnapshotMetadata dataclasses

**Tests required**:
- Import valid STIX
- Reject malformed STIX
- Version extraction
- Deterministic lookup
- Status reporting

**Security concerns**: Input validation, path traversal prevention

**Rollback risk**: Low — new module, no existing code changes

**Acceptance criteria**:
- Can import STIX 2.1 JSON
- Can retrieve technique by ID
- Returns None for unknown IDs
- Status reporting correct

---

### Checkpoint 6.2 — ATT&CK Import / Validation

**Objective**: Implement import CLI command and validation logic.

**Files likely affected**:
- `app/attck/importer.py` (new)
- `main.py` (add import subcommand)
- `app/config/default.yaml` (add import config)

**Dependencies**: 6.1

**API changes**: New CLI command

**Data model changes**: None

**Tests required**:
- Import validation
- Atomic swap
- Rollback on corruption
- Previous snapshot retention

**Security concerns**: Malformed STIX, oversized files

**Rollback risk**: Low — new module

**Acceptance criteria**:
- CLI command imports STIX
- Validation rejects invalid input
- Atomic swap works
- Rollback to previous works

---

### Checkpoint 6.3 — Approved Mapping Registry

**Objective**: Implement AttckMappingRegistry with approved mappings.

**Files likely affected**:
- `app/attck/mapping_registry.py` (new)
- `app/detection/rule_loader.py` (add subtechnique parsing)
- `rules/*.yaml` (add subtechnique field where needed)

**Dependencies**: 6.1

**API changes**: New service, RuleDefinition gains subtechnique

**Data model changes**: RuleDefinition gains subtechnique field

**Tests required**:
- Approved mappings loaded
- Rejected mappings not loaded
- Unknown rules return None
- mapping_type preservation

**Security concerns**: None

**Rollback risk**: Medium — RuleDefinition schema change

**Acceptance criteria**:
- Registry loads approved mappings
- Lookup by (rule_id, technique_id) works
- Unknown rules return None

---

### Checkpoint 6.4 — Alert ATT&CK Enrichment

**Objective**: Implement AttckEnrichmentService and integrate into AlertManager.

**Files likely affected**:
- `app/attck/enrichment_service.py` (new)
- `app/models/alert.py` (add attck_observations to metadata)
- `app/alerting/alert_manager.py` (call enrichment)
- `app/models/detection_result.py` (schema_version bump)
- `app/models/alert.py` (schema_version bump)

**Dependencies**: 6.1, 6.3

**API changes**: Alert.metadata gains attck_observations

**Data model changes**: Alert schema_version 2→3, DetectionResult schema_version 1→2

**Tests required**:
- Matched detection → observation
- Unmatched detection → no observation
- DIRECT/SUPPORTED/CONTEXTUAL/NONE handling
- Missing ATT&CK object handling
- ATT&CK unavailable handling

**Security concerns**: No DecisionEngine influence, no severity mutation

**Rollback risk**: Medium — schema version changes

**Acceptance criteria**:
- Enrichment produces correct observations
- Alert unchanged when ATT&CK unavailable
- No detection pipeline changes

---

### Checkpoint 6.5 — ATT&CK Search Filters

**Objective**: Extend AlertSearchService with ATT&CK filters.

**Files likely affected**:
- `app/services/alert_search_service.py` (add filters)
- `app/lifecycle/filtering.py` (add filter functions)

**Dependencies**: 6.4

**API changes**: search() gains optional ATT&CK filters

**Data model changes**: None

**Tests required**:
- technique_id filter
- subtechnique_id filter
- mapping_type filter
- tactic filter
- Queue + persistence merge
- Degraded ATT&CK state

**Security concerns**: Bounded queries, no injection

**Rollback risk**: Low — optional parameters

**Acceptance criteria**:
- Filters work correctly
- Backward compatible (filters optional)
- Deterministic ordering preserved

---

### Checkpoint 6.6 — Investigation / Incident Integration

**Objective**: Extend InvestigationContextService and IncidentService with ATT&CK data.

**Files likely affected**:
- `app/services/investigation_context_service.py` (add attck_observations)
- `app/models/entity_investigation_context.py` (add attck fields)
- `app/incident/incident_service.py` (derive ATT&CK from alerts)
- `app/models/incident.py` (add attck fields)

**Dependencies**: 6.4

**API changes**: EntityInvestigationContext gains attck fields, Incident gains attck fields

**Data model changes**: EntityInvestigationContext, Incident schema changes

**Tests required**:
- Entity context with ATT&CK
- Incident context with ATT&CK
- Technique separation
- Bounded results
- ATT&CK unavailable

**Security concerns**: None

**Rollback risk**: Medium — schema changes

**Acceptance criteria**:
- Context includes ATT&CK observations
- Incident derives from alerts
- Unavailable ATT&CK handled gracefully

---

### Checkpoint 6.7 — Observed-Evidence Correlation

**Objective**: Document correlation semantics, no code changes.

**Files likely affected**: None (documentation only)

**Dependencies**: 6.4

**API changes**: None

**Data model changes**: None

**Tests required**: None (behavioral documentation)

**Security concerns**: None

**Rollback risk**: None

**Acceptance criteria**:
- Documentation clarifies ATT&CK relationships ≠ causality
- Sequence labeling guidelines documented

---

### Checkpoint 6.8 — Replay / Hardening

**Objective**: Ensure replay determinism and harden edge cases.

**Files likely affected**:
- `app/replay/replay_engine.py` (verify ATT&CK usage)
- `tests/test_replay*.py` (add ATT&CK replay tests)

**Dependencies**: 6.4, 6.5, 6.6

**API changes**: None

**Data model changes**: None

**Tests required**:
- Deterministic enrichment in replay
- Snapshot change behavior
- Version traceability

**Security concerns**: None

**Rollback risk**: Low

**Acceptance criteria**:
- Replay deterministic with same snapshot
- Version stored in observations

---

## TODO 23 — Final Scope Gate

### MUST IMPLEMENT

1. ATT&CK Knowledge Layer (import, validate, read-only access)
2. Approved Mapping Registry (versioned, explicit mappings)
3. Alert ATT&CK Enrichment (post-decision, non-influential)
4. ATT&CK Search Filters (technique, subtechnique, mapping_type, tactic)
5. Investigation Context Integration (ATT&CK observations in context)
6. Incident-Level ATT&CK Summaries (derived from alerts)
7. Failure/Degradation Semantics (graceful degradation)

### MUST NOT IMPLEMENT

1. ML anomaly detection
2. LLM-generated conclusions
3. Autonomous attribution
4. Graph database
5. Custom ATT&CK replacement
6. Automatic remediation
7. Severity manipulation via ATT&CK
8. Suppression/whitelisting via ATT&CK
9. Full case-management system
10. Distributed event store
11. RBAC redesign
12. Independent ATT&CK persistence
13. ATT&CK influencing detection/confidence/severity
14. "Attack chain" labeling
15. Causal inference from ATT&CK relationships

### DEFER

1. ATT&CK relationship navigation (parent/child traversal)
2. Observed technique sequence generation
3. Cross-entity investigation pivots via ATT&CK
4. Temporal correlation of ATT&CK observations
5. Multi-version ATT&CK snapshot support
6. ATT&CK knowledge version diffing
7. Automatic snapshot updates

### ARCHITECTURAL INVARIANTS

```
1. SUPPORTED != DIRECT
   Mapping type is a structural field, not UI wording.

2. ATT&CK does not make detections.
   Detection pipeline is unchanged.

3. ATT&CK does not change severity or confidence.
   Enrichment is post-decision.

4. ATT&CK relationships do not establish causality.
   Relationships are semantic navigation only.

5. Mapping belongs to configured detection rules.
   Not to generic detector classes.

6. Existing YAML ATT&CK metadata is not authoritative.
   Mapping registry is the source of truth.

7. Core detection works without ATT&CK.
   ATT&CK is optional.

8. ATT&CK enrichment is post-decision.
   DecisionEngine unchanged.

9. Evidence remains traceable.
   Each observation links to source DetectionResult.

10. Search remains bounded and deterministic.
    Same filters → same results.

11. Entity correlation remains explicit and bounded.
    No new entity semantics.

12. No graph database.
    Simple hash map lookups.

13. No ML.
    Deterministic enrichment only.

14. No autonomous attribution.
    Observations are behavioral, not attributive.

15. No automatic remediation.
    Read-only enrichment only.
```

---

## TODO 24 — Stop Condition

### Checkpoints Completed

- [x] Current code inspected (2040 tests passing, Phase 5.5 accepted)
- [x] Every proposed integration point grounded in existing architecture
- [x] CP3.1 semantics preserved exactly
- [x] No new ATT&CK semantic assumptions invented
- [x] No production code modified
- [x] No YAML modified
- [x] No dependencies added
- [x] No tests added
- [x] No implementation files created

### Ambiguities Flagged

1. **RuleDefinition vs DetectionRule**: Two rule models exist. Phase 6 should use RuleDefinition (YAML loader) for mapping registry, but DetectionRule (contract) for future extensibility. Clarify which is authoritative for ATT&CK metadata.

2. **Subtechnique parsing**: RuleDefinition currently lacks subtechnique field. Adding it requires YAML schema change. Confirm this is acceptable.

3. **Snapshot import trigger**: Should import be manual (CLI command) or automatic (on startup if flag set)? Default to manual for safety.

4. **Mapping source**: Mappings can come from YAML rule metadata or explicit config file. Which is authoritative if both exist? Recommend explicit config overrides YAML.

---

## CP5 ARCHITECTURE STATUS

**[ACCEPTABLE]**

The architecture is sound, grounded in existing code, and preserves all CP3.1 semantics. No fundamental issues found.

---

## IMPLEMENTATION MAY BEGIN

**[YES]**

Implementation can proceed with Checkpoint 6.1.

---

## BLOCKERS

**None.**

All ambiguities flagged above are design decisions, not blockers. They can be resolved during implementation or via explicit decision records.

---

## Appendix A: File Impact Summary

| File | Change Type | Description |
|------|-------------|-------------|
| `app/attck/knowledge_service.py` | NEW | ATT&CK knowledge layer |
| `app/attck/mapping_registry.py` | NEW | Mapping registry |
| `app/attck/enrichment_service.py` | NEW | Enrichment service |
| `app/attck/models.py` | NEW | Data models |
| `app/attck/importer.py` | NEW | Import logic |
| `app/models/alert.py` | MODIFY | schema_version 2→3, metadata gains attck_observations |
| `app/models/detection_result.py` | MODIFY | schema_version 1→2 |
| `app/models/entity_investigation_context.py` | MODIFY | Add attck fields |
| `app/models/incident.py` | MODIFY | Add attck fields |
| `app/models/configuration.py` | MODIFY | Add AttckConfig |
| `app/detection/rule_loader.py` | MODIFY | Add subtechnique parsing |
| `app/alerting/alert_manager.py` | MODIFY | Call enrichment service |
| `app/services/alert_search_service.py` | MODIFY | Add ATT&CK filters |
| `app/lifecycle/filtering.py` | MODIFY | Add ATT&CK filter functions |
| `app/services/investigation_context_service.py` | MODIFY | Add ATT&CK context |
| `app/incident/incident_service.py` | MODIFY | Derive ATT&CK from alerts |
| `config/default.yaml` | MODIFY | Add attck section |
| `main.py` | MODIFY | Add import subcommand |

**Total**: 10 new files, 9 modified files.

---

## Appendix B: Test Count Projection

| Category | Estimated Tests |
|----------|----------------|
| Knowledge layer | 15 |
| Mapping | 12 |
| Enrichment | 20 |
| Search | 15 |
| Investigation | 12 |
| Security | 10 |
| Replay | 8 |
| Integration | 15 |
| **Total** | **107** |

**Projected total**: 2040 + 107 = 2147 tests.

---

*End of Phase 6 Checkpoint 5 Architecture Report*

## Related Documents

- [[Architecture]]
- [[PHASE_6_CHECKPOINT_4_ATTCK_ARCHITECTURE]]
- [[PHASE_6_CHECKPOINT_5_CORRECTED_REPORT]]
- [[PHASE_6_CHECKPOINT_3.1_MAPPING_AUDIT]]
- [[CURRENT_STATE]]
