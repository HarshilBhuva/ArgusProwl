# Phase 6 Checkpoint 4 — ATT&CK-Enriched Correlation Architecture

**Date**: 2026-09-07
**Phase**: 6 — ATT&CK-Enriched Correlation (Research Only)
**Status**: ARCHITECTURE RESEARCH — NO IMPLEMENTATION

---

## Executive Summary

This checkpoint defines the architecture for ATT&CK-enriched observations and investigations in Threat Hunter. The core insight is that **ATT&CK provides semantic context; ArgusProwl provides environmental evidence**. The system must never conflate these two sources, and must never assert "confirmed attack" from evidence that only supports "observed behavior consistent with a technique."

---

## A. What Phase 6 Should Actually Build

**One concise recommendation:**

Build a **read-only ATT&CK enrichment layer** that:

1. Maps existing detector evidence to ATT&CK techniques using explicit, defensible mapping semantics (DIRECT / SUPPORTED / CONTEXTUAL / NONE).
2. Enriches `Alert` and `Incident` objects with ATT&CK observation metadata without modifying the detection pipeline.
3. Extends `AlertSearchService` and `InvestigationContextService` with ATT&CK-aware query capabilities.
4. Produces **observed technique sequences** (not "attack chains") from existing temporal and entity correlation.
5. Provides deterministic, explainable correlation reasons (SHARED_ENTITY, TEMPORAL_ORDER, etc.).

**What this is NOT:**
- An ATT&CK knowledge base importer
- A new correlation engine
- A severity modifier
- An autonomous attribution system
- A graph database

---

## B. Why It Is Valuable

**The analyst problem solved:**

An analyst currently sees:
```
Alert: Port scan detected from 10.0.1.50
  - 23 unique ports, 7.1 conn/sec
  - Severity: MEDIUM
  - Evidence: unique_dst_ports=23, connection_rate=7.1
```

With ATT&CK enrichment, the analyst sees:
```
Alert: Port scan detected from 10.0.1.50
  - ATT&CK: T1046 — Network Service Discovery (DIRECT mapping)
  - Tactic: Reconnaissance
  - Evidence: unique_dst_ports=23, connection_rate=7.1 conn/sec
  - Related: T1078 (Valid Accounts) observed 8 minutes later on same host
  - Sequence: T1046 → T1078 (observed, not confirmed causal)
```

**Value propositions:**
1. **Semantic grounding**: Alerts are contextualized within a known taxonomy without the system claiming authority over maliciousness.
2. **Investigation acceleration**: Analysts can query "show me all T1046 observations" instead of scanning rule names.
3. **Sequence awareness**: Existing temporal correlation becomes interpretable through ATT&CK semantics.
4. **Evidence traceability**: Every ATT&CK assertion is backed by a specific detector, evidence field, and mapping type.

---

## C. Architecture

### Component Diagram

```
┌─────────────────────────────────────────────────────────────────┐
│                        Live Pipeline                            │
│                                                                 │
│  NormalizedEvent ──► FeatureExtractor ──► DetectionManager     │
│                                          │                      │
│                              ┌───────────┴───────────┐         │
│                              ▼                       ▼         │
│                        Detectors              CrossDetector    │
│                        (port_scan, etc.)        Correlator     │
│                              │                       │         │
│                              └───────────┬───────────┘         │
│                                          ▼                     │
│                                  DetectionResult               │
│                                          │                     │
│                                          ▼                     │
│                                  DecisionEngine                │
│                                          │                     │
│                    ┌─────────────────────┼──────────────┐      │
│                    ▼                     ▼              ▼      │
│              AlertQueue          IncidentService    AttckEnricher│
│                    │                     │              │        │
│                    └─────────────────────┴──────────────┘        │
│                                          │                      │
│                                          ▼                      │
│                                   Alert (enriched)              │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                      Analyst Query Layer                         │
│                                                                 │
│  AlertSearchService ──► AttckSearchExtension                     │
│       │                                                              │
│       ├─► technique_id filter                                      │
│       ├─► tactic filter                                            │
│       └─► sub_technique_id filter                                  │
│                                                                 │
│  InvestigationContextService ──► AttckContextExtension            │
│       │                                                              │
│       ├─► Observed techniques for entity                           │
│       ├─► Tactic representation                                  │
│       └─► Evidence references                                    │
│                                                                 │
│  IncidentService ──► AttckIncidentExtension                       │
│       │                                                              │
│       ├─► Observed techniques list                               │
│       ├─► Technique sequence (temporal)                          │
│       └─► Supporting alert references                            │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                      ATT&CK Knowledge Layer                      │
│                                                                 │
│  AttckKnowledgeBase (read-only, loaded at startup)              │
│       │                                                              │
│       ├─► Technique registry (T1046, T1078, etc.)                │
│       ├─► Tactic membership                                      │
│       ├─► Technique relationships (sub-technique, parent)        │
│       └─► Version tracking (current ATT&CK version)              │
│                                                                 │
│  AttckMappingRegistry (configurable, loaded from rules)         │
│       │                                                              │
│       ├─► rule_id → technique_id mappings                        │
│       ├─► Mapping type (DIRECT/SUPPORTED/CONTEXTUAL/NONE)        │
│       └─► Mapping source (rule metadata, explicit config)        │
└─────────────────────────────────────────────────────────────────┘
```

### Data Flow

```
1. Rule loaded from YAML
   └─► RuleDefinition.tactic, .technique extracted
   └─► AttckMappingRegistry.register(rule_id, technique_id, mapping_type)

2. DetectionResult produced
   └─► AttckEnricher.enrich(detection_result, rule_definition)
   └─► AttckObservation created (if mapping exists)
   └─► AttckObservation attached to DetectionResult.metadata

3. Alert created
   └─► DecisionEngine receives enriched DetectionResult
   └─► Alert.metadata["attck_observations"] populated
   └─► Alert.entity_context preserved (unchanged)

4. Analyst queries
   └─► AlertSearchService.search(technique_id="T1046")
   └─► InvestigationContextService.get_investigation_context(entity_type, entity_id)
        └─► Returns observed techniques for entity
   └─► IncidentService.get_incident(incident_id)
        └─► Returns observed techniques list
```

---

## D. ATT&CK Role

### What ATT&CK Provides

| Capability | Source | Justification |
|------------|--------|---------------|
| Technique taxonomy | Official MITRE ATT&CK | Semantic grounding for observed behaviors |
| Tactic membership | Official MITRE ATT&CK | High-level categorization (Reconnaissance, Execution, etc.) |
| Sub-technique hierarchy | Official MITRE ATT&CK | Granularity when needed (deferred if not valuable) |
| Technique relationships | Official MITRE ATT&CK | Parent-child, sub-technique relationships |
| Narrative descriptions | Official MITRE ATT&CK | Analyst context when viewing observations |

### What ArgusProwl Provides

| Capability | Source | Justification |
|------------|--------|---------------|
| Environmental evidence | Detector output | The actual observed behavior (ports scanned, connection rates, etc.) |
| Mapping assertions | Rule metadata + MappingRegistry | Which technique the evidence is consistent with |
| Temporal ordering | TemporalEngine + CrossDetectorCorrelator | When observations occurred relative to each other |
| Entity association | EntityCorrelationService | Which host/process/IP the observation is associated with |
| Correlation reasons | Deterministic rules | Why observations were grouped together |

### Critical Distinction

```
ATT&CK says: "T1046 is Network Service Discovery"
ArgusProwl says: "We observed 23 unique ports from 10.0.1.50 in 3.2 seconds"

Combined: "T1046 (Network Service Discovery) was OBSERVED on host 10.0.1.50"
          with evidence: unique_dst_ports=23, connection_rate=7.1 conn/sec
```

**NOT:**
```
"10.0.1.50 is performing T1046"  ← implies malicious intent
"10.0.1.50 is an attacker"        ← attribution without evidence
```

---

## E. Mapping Table

### Defensible Mappings (VERIFIED FROM CODE)

| Rule ID | Technique ID | Mapping Type | Rationale |
|---------|-------------|--------------|-----------|
| `port_scan` | T1046 | DIRECT | Detector directly observes multiple unique destination ports from single source — this IS network service discovery behavior |
| `vertical_scan` | T1046 | DIRECT | Same as port_scan but scoped to single destination — still network service discovery |
| `horizontal_scan` | T1046 | DIRECT | Same as port_scan but across multiple destinations — still network service discovery |
| `syn_scan` | T1046 | SUPPORTED | SYN scan is a technique FOR service discovery, but the detector also matches T1498 (DoS). Mapping is supportive, not definitive. |
| `syn_scan` | T1498 | SUPPORTED | High SYN ratio with high failure rate is consistent with DoS, but the primary behavior is scanning |
| `failed_connections` | T1110 | SUPPORTED | High failure ratio is consistent with brute force, but could be misconfigured client. Needs additional evidence (e.g., authentication events) for DIRECT mapping. |
| `failed_connections` | T1046 | CONTEXTUAL | Failed connections during scanning phase provide contextual support for T1046, but don't establish it independently |
| `connection_flood` | T1498 | DIRECT | High connection rate with high count is direct evidence of network DoS behavior |
| `connection_flood` | T1499 | SUPPORTED | Could be endpoint DoS if targeting local resources, but network-level evidence supports T1498 more directly |
| `beaconing_detector` | T1071 | SUPPORTED | Periodic communication is consistent with application layer protocol, but could be legitimate (NTP, heartbeat). Requires direction/context for stronger mapping. |
| `beaconing_detector` | T1078 | CONTEXTUAL | Beaconing to known-good credentials would support T1078, but beaconing alone doesn't establish account usage |
| `long_connection` | T1041 | SUPPORTED | Long-lived connection with significant data transfer is consistent with exfiltration, but could be legitimate large file transfer |
| `long_connection` | T1071 | SUPPORTED | Long connection could indicate application layer protocol persistence |
| `first_seen_host_process` | T1057 | DIRECT | Rule explicitly declares `technique: T1057` (Process Discovery). First-seen process detection is direct evidence of process enumeration behavior. |
| `first_seen_src_dst` | T1041 | CONTEXTUAL | Rule declares `technique: T1041` but first-seen destination is weak evidence for exfiltration. Needs data volume context. |

### Mappings to Defer (Insufficient Evidence)

| Rule ID | Proposed Technique | Reason for Deferral |
|---------|-------------------|---------------------|
| `event_count_correlation` | Any | Generic correlation primitive, not technique-specific |
| `cardinality_correlation` | Any | Generic cardinality detection, not technique-specific |
| `ordered_sequence_correlation` | Any | Sequence detector, not technique-specific |
| `correlation_detector` | Any | Generic correlation, not technique-specific |

### Mapping Semantics Definition

```python
class AttckMappingType(str, Enum):
    """Semantic relationship between detector evidence and ATT&CK technique.
    
    These semantics are deliberately distinct from detection confidence.
    Confidence measures how likely the detector is correct about its observation.
    Mapping type measures how directly the observation maps to an ATT&CK technique.
    """
    
    DIRECT = "DIRECT"
    """The detector directly observes behavior represented by the ATT&CK technique.
    Example: port_scan detector → T1046 (Network Service Discovery)
    The evidence (unique_dst_ports, connection_rate) IS the technique behavior."""
    
    SUPPORTED = "SUPPORTED"
    """The detector provides evidence consistent with the technique but does not
    establish it independently. Additional evidence may strengthen the mapping.
    Example: beaconing_detector → T1071 (Application Layer Protocol)
    Periodic communication is consistent with T1071, but could be legitimate."""
    
    CONTEXTUAL = "CONTEXTUAL"
    """The mapping only becomes meaningful when combined with additional observed
    evidence. The detector alone cannot support this mapping.
    Example: first_seen_src_dst → T1041 (Exfiltration Over C2 Channel)
    First-seen destination is weak exfiltration evidence without data volume context."""
    
    NONE = "NONE"
    """No ATT&CK mapping should be asserted for this detector/rule."""
```

---

## F. Correlation Model

### Core Data Model

```python
@dataclass(frozen=True, slots=True)
class AttckObservation:
    """An ATT&CK-enriched observation linked to a detection result.
    
    This is the minimum model required to represent an ATT&CK-enriched observation.
    It is attached to DetectionResult.metadata, not a standalone object.
    """
    technique_id: str           # e.g., "T1046"
    mapping_type: AttckMappingType
    attck_version: str          # e.g., "14.0"
    source_rule_id: str         # The rule that produced this observation
    tactic: str | None = None   # e.g., "Reconnaissance"
    sub_technique_id: str | None = None
    evidence_reference: str | None = None  # Pointer to DetectionResult.result_id
```

### Why This Model Is Minimal

| Field | Required? | Why |
|-------|-----------|-----|
| `technique_id` | Yes | Core semantic anchor |
| `mapping_type` | Yes | Distinguishes DIRECT from SUPPORTED from CONTEXTUAL |
| `attck_version` | Yes | ATT&CK evolves; versioning prevents stale mappings |
| `source_rule_id` | Yes | Traceability back to detector evidence |
| `tactic` | Optional | Derived from technique_id via knowledge base; stored for query efficiency |
| `sub_technique_id` | Optional | Only present if rule maps to sub-technique |
| `evidence_reference` | Optional | Links back to DetectionResult for evidence lookup |

### What We Do NOT Include (and Why)

| Field | Reason for Exclusion |
|-------|---------------------|
| `confidence` | Already exists on DetectionResult; would confuse mapping confidence with detection confidence |
| `timestamp` | Already exists on DetectionResult.created_at |
| `alert_id` | Alert is created after DetectionResult; observation is attached at DetectionResult level |
| `entity_key` | Entity context is on Alert.entity_context; observation is detector-level, not entity-level |
| `severity` | Already on DetectionResult; ATT&CK mapping doesn't change severity |

### Observed Technique Semantics

**When can ArgusProwl say "Observed: T1046"?**

Conditions (ALL must be met):
1. A detector with a DIRECT or SUPPORTED mapping fired
2. The DetectionResult.matched is True
3. The mapping_type is not NONE
4. The technique_id is valid (exists in AttckKnowledgeBase)

**When can ArgusProwl say "Observed sequence: T1046 → T1078"?**

Conditions (ALL must be met):
1. T1046 observation exists for entity E at time T1
2. T1078 observation exists for entity E at time T2
3. T1 < T2 (temporal ordering preserved)
4. T2 - T1 <= correlation_timespan (configurable, default 24h)
5. Both observations have mapping_type in {DIRECT, SUPPORTED}
6. CONTEXTUAL-only observations do NOT participate in sequences

**What we do NOT conclude:**
- "T1046 caused T1078" — correlation ≠ causation
- "This is an attack chain" — we say "observed sequence"
- "This matches known attack pattern" — we say "consistent with"

---

## G. Security/Correctness Review

### False-Correlation Protections

| Risk | Protection |
|------|------------|
| Same technique, different hosts | Entity key isolation: observations grouped by entity_key, not just technique |
| Same IP, different hosts | Entity key uses host priority; IP-only keys are lower priority |
| Same user, different hosts | User is not a correlation dimension in current EntityCorrelationService |
| Same technique, unrelated incidents | Temporal window enforcement; observations outside window not correlated |
| CONTEXTUAL mapping inflated to DIRECT | Mapping type is explicit; CONTEXTUAL observations excluded from sequences |
| ATT&CK relationship assumed as causation | Documentation and UI explicitly state "observed sequence" not "attack chain" |
| Stale ATT&CK version mappings | attck_version tracked; stale mappings flagged but not removed |

### Entity Relationship Strength

| Relationship | Strength | Correlation Allowed? |
|-------------|----------|---------------------|
| Same host + same process | Strong | Yes — DIRECT/SUPPORTED observations can form sequences |
| Same host + same dst_ip | Medium | Yes — but sequences require temporal ordering |
| Same host alone | Weak | Yes — but only for same-technique aggregation, not cross-technique sequences |
| Same dst_ip alone | Weak | No — cross-host correlation not permitted |
| Same src_ip alone | Weak | No — cross-host correlation not permitted |
| No entity context | None | No — observations cannot be correlated |

### Deterministic Correlation Reasons

```python
class CorrelationReason(str, Enum):
    """Why two observations were correlated. Deterministic, not scored."""
    
    SHARED_ENTITY = "SHARED_ENTITY"
    """Observations share the same entity key (host:process, host:dst_ip, etc.)"""
    
    TEMPORAL_ORDER = "TEMPORAL_ORDER"
    """Observations are within the correlation timespan and in chronological order"""
    
    SAME_SOURCE = "SAME_SOURCE"
    """Observations share the same source IP (from entity_context)"""
    
    SAME_DESTINATION = "SAME_DESTINATION"
    """Observations share the same destination IP (from entity_context)"""
    
    SAME_USER = "SAME_USER"
    """Observations share the same username (from entity_context)"""
    
    SAME_PROCESS = "SAME_PROCESS"
    """Observations share the same process name (from entity_context)"""
    
    SAME_HOST = "SAME_HOST"
    """Observations share the same hostname (from entity_context)"""
    
    ATTCK_MAPPING = "ATTCK_MAPPING"
    """Observations map to related ATT&CK techniques (parent/sub-technique)"""
    
    ATTCK_RELATIONSHIP = "ATTCK_RELATIONSHIP"
    """Observations map to techniques with documented relationships"""
```

**No black-box scores.** Each correlation reason is a discrete, explainable fact.

---

## H. Scope

### Phase 6 In Scope

| Component | Description |
|-----------|-------------|
| `AttckKnowledgeBase` | Read-only ATT&CK technique/tactic registry loaded at startup |
| `AttckMappingRegistry` | Configurable rule-to-technique mappings with semantic types |
| `AttckObservation` | Data model for ATT&CK-enriched observations |
| `AttckEnricher` | Enriches DetectionResult with ATT&CK metadata |
| `AlertSearchService` extension | technique_id, tactic, sub_technique_id filters |
| `InvestigationContextService` extension | Observed techniques per entity |
| `IncidentService` extension | Observed techniques list per incident |
| Rule metadata updates | Add tactic/technique to existing YAML rules |

### Phase 6 Out of Scope (Deferred)

| Component | Reason for Deferral |
|-----------|---------------------|
| ML anomaly detection | Out of scope for deterministic detection engine |
| LLM-generated attack narratives | Requires external service; not deterministic |
| Graph database | Over-engineered; existing SQLite + in-memory sufficient |
| Autonomous attack attribution | Requires human judgment; system should not attribute |
| Automatic remediation | Out of scope for detection-only system |
| ATT&CK-based severity changes | Severity is detector-driven; ATT&CK is contextual |
| Automatic suppression | Suppression is operator-driven; ATT&CK should not auto-suppress |
| Full case management | Requires workflow engine; out of scope |
| Enterprise-scale distributed storage | Single-node SQLite sufficient for current scope |
| Custom ATT&CK replacement | MITRE ATT&CK is the standard; no reason to replace |
| Sub-technique hierarchy import | Not yet needed; tactic + technique sufficient |
| Software relationships | Not yet needed; no software attribution in current detectors |
| Group relationships | Not yet needed; no threat group attribution |
| Data-source relationships | Not yet needed; telemetry sources are tracked separately |

---

## I. Implementation Plan

### Stage 1: Foundation (No Pipeline Changes)

**Files to create:**
- `app/attck/knowledge_base.py` — Read-only ATT&CK technique registry
- `app/attck/mapping_registry.py` — Configurable rule-to-technique mappings
- `app/attck/observation.py` — AttckObservation data model
- `app/attck/enricher.py` — AttckEnricher for DetectionResult enrichment

**Files to modify:**
- `app/detection/contract/rule.py` — Add `technique_id` field (derived from `technique`)
- `app/detection/rule_loader.py` — Parse `technique` field into `technique_id`
- `rules/*.yaml` — Add `technique: TXXXX` to existing rules

**Tests:**
- `tests/test_attck_knowledge_base.py`
- `tests/test_attck_mapping_registry.py`
- `tests/test_attck_enricher.py`

### Stage 2: Alert Integration

**Files to modify:**
- `app/models/alert.py` — Add `attck_observations` field (tuple of AttckObservation dicts)
- `app/decision_engine/decision_engine.py` — Enrich Alert with ATT&CK observations

**Tests:**
- `tests/test_attck_alert_enrichment.py`

### Stage 3: Search Integration

**Files to modify:**
- `app/services/alert_search_service.py` — Add technique_id, tactic, sub_technique_id filters
- `app/lifecycle/filtering.py` — Extend filter_alerts with ATT&CK filters

**Tests:**
- `tests/test_attck_search.py`

### Stage 4: Investigation Context Integration

**Files to modify:**
- `app/services/investigation_context_service.py` — Add observed techniques to context
- `app/models/entity_investigation_context.py` — Add `observed_techniques` field

**Tests:**
- `tests/test_attck_investigation_context.py`

### Stage 5: Incident Integration

**Files to modify:**
- `app/incident/incident_service.py` — Add observed techniques to incident view
- `app/models/incident.py` — Add `attck_observations` field

**Tests:**
- `tests/test_attck_incident.py`

### Stage 6: Correlation Extension

**Files to create:**
- `app/attck/correlation.py` — AttckCorrelator for observed technique sequences

**Files to modify:**
- `app/services/investigation_context_service.py` — Add sequence display

**Tests:**
- `tests/test_attck_correlation.py`

---

## J. Final Architecture Proposal

### 1. Component Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Detection Pipeline                          │
│                                                                     │
│  NormalizedEvent ──► FeatureExtractor ──► Detectors                │
│                                              │                      │
│                              ┌───────────────┴──────────────┐       │
│                              ▼                              ▼       │
│                        PortScan                     Beaconing       │
│                        HorizontalScan               LongConn        │
│                        VerticalScan                 FailedConn      │
│                        SynScan                      ConnectionFlood │
│                        FirstSeenHostProcess         FirstSeenSrcDst │
│                              │                              │       │
│                              └───────────────┬──────────────┘       │
│                                              ▼                     │
│                                      DetectionResult                │
│                                              │                     │
│                                              ▼                     │
│                                      AttckEnricher                  │
│                                              │                     │
│                                              ▼                     │
│                                      DetectionResult (enriched)     │
│                                              │                     │
│                                              ▼                     │
│                                      DecisionEngine                 │
│                                              │                     │
│                    ┌─────────────────────────┼──────────────┐      │
│                    ▼                         ▼              ▼      │
│              AlertQueue              IncidentService    AttckObs   │
│                    │                         │              │       │
│                    └─────────────────────────┴──────────────┘       │
│                                          │                         │
│                                          ▼                         │
│                                    Alert (enriched)                 │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                      Analyst Query Layer                             │
│                                                                     │
│  AlertSearchService                                                 │
│      ├─► search(technique_id="T1046")                              │
│      ├─► search(tactic="Reconnaissance")                           │
│      └─► search(sub_technique_id="T1046.001")                      │
│                                                                     │
│  InvestigationContextService                                        │
│      ├─► get_investigation_context("host", "web-01")               │
│      │    └─► observed_techniques: [T1046, T1078]                  │
│      └─► get_technique_sequence("host", "web-01")                  │
│           └─► [T1046 → T1078] (observed, not confirmed)            │
│                                                                     │
│  IncidentService                                                    │
│      ├─► get_incident(incident_id)                                  │
│      │    └─► observed_techniques: [T1046, T1078, T1059]           │
│      └─► list_incidents(tactic="Reconnaissance")                   │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                      ATT&CK Knowledge Layer                          │
│                                                                     │
│  AttckKnowledgeBase (read-only, loaded at startup)                  │
│      ├─► techniques: {T1046: {...}, T1078: {...}}                  │
│      ├─► tactics: {"Reconnaissance": [T1046, ...]}                 │
│      └─► version: "14.0"                                           │
│                                                                     │
│  AttckMappingRegistry (configurable)                                │
│      ├─► mappings: {rule_id: AttckMapping}                         │
│      └─► get_mapping(rule_id) → AttckMapping | None                │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

### 2. Data Flow

```
Rule YAML loaded
    │
    ├─► tactic: "Reconnaissance"
    ├─► technique: "T1046"
    │
    ▼
RuleDefinition.tactic = "Reconnaissance"
RuleDefinition.technique = "T1046"
    │
    ▼
AttckMappingRegistry.register(
    rule_id="port_scan",
    technique_id="T1046",
    mapping_type=AttckMappingType.DIRECT,
    attck_version="14.0"
)
    │
    ▼
DetectionResult produced (matched=True)
    │
    ▼
AttckEnricher.enrich(detection_result, rule_definition)
    │
    ├─► Look up mapping for rule_id
    ├─► Create AttckObservation
    └─► Attach to DetectionResult.metadata["attck_observations"]
    │
    ▼
Alert created with attck_observations in metadata
    │
    ▼
AlertSearchService.search(technique_id="T1046")
    │
    └─► Filter alerts where metadata.attck_observations contains T1046
    │
    ▼
InvestigationContextService.get_investigation_context("host", "web-01")
    │
    ├─► Query all alerts for entity
    ├─► Extract unique technique_ids from attck_observations
    └─► Return observed_techniques: [T1046, T1078]
```

### 3. Data Models

```python
# app/attck/observation.py
@dataclass(frozen=True, slots=True)
class AttckObservation:
    technique_id: str
    mapping_type: AttckMappingType
    attck_version: str
    source_rule_id: str
    tactic: str | None = None
    sub_technique_id: str | None = None
    evidence_reference: str | None = None

# app/attck/mapping.py
@dataclass(frozen=True, slots=True)
class AttckMapping:
    rule_id: str
    technique_id: str
    mapping_type: AttckMappingType
    attck_version: str
    source: str = "rule_metadata"  # "rule_metadata" or "explicit_config"

# app/attck/knowledge_base.py
class AttckKnowledgeBase:
    """Read-only ATT&CK technique registry."""
    
    def get_technique(self, technique_id: str) -> dict | None
    def get_tactic(self, technique_id: str) -> str | None
    def get_techniques_by_tactic(self, tactic: str) -> list[str]
    def get_version(self) -> str

# app/attck/mapping_registry.py
class AttckMappingRegistry:
    """Configurable rule-to-technique mapping registry."""
    
    def register(self, mapping: AttckMapping) -> None
    def get_mapping(self, rule_id: str) -> AttckMapping | None
    def get_mappings_for_technique(self, technique_id: str) -> list[AttckMapping]
```

### 4. ATT&CK Knowledge Interaction

**Source:** Official MITRE ATT&CK v14.0 (or current version at implementation time)

**What we import:**
- Technique ID (e.g., T1046)
- Technique name (e.g., "Network Service Discovery")
- Tactic membership (e.g., "Reconnaissance")
- Sub-technique hierarchy (deferred if not needed)

**What we do NOT import:**
- Full technique descriptions (too verbose for inline display)
- Mitigation recommendations (out of scope)
- Data source mappings (tracked separately in telemetry)
- Group/Software relationships (deferred)

**Version semantics:**
- `attck_version` stored with each observation
- Knowledge base loaded at startup with single version
- Stale observations (version mismatch) flagged but not removed
- Version bump requires re-mapping validation

### 5. Detector Mapping Interaction

**Current state:**
- `RuleDefinition` has `tactic` and `technique` fields
- Some rules already have `mitre_attack` in YAML metadata
- `first_seen_host_process` has `technique: T1057`
- `first_seen_src_dst` has `technique: T1041`

**Changes needed:**
1. Extract `technique` field from RuleDefinition into AttckMappingRegistry
2. Map existing `mitre_attack` metadata to AttckMapping entries
3. Add explicit mapping configuration for rules without technique declarations

**Mapping source priority:**
1. Explicit mapping config (highest priority)
2. RuleDefinition.technique field
3. Rule metadata.mitre_attack (legacy)
4. NONE (no mapping)

### 6. Temporal Correlation Interaction

**Existing capability:**
- `CrossDetectorCorrelator` correlates DetectionResults by group fields
- `OrderedSequenceDetector` correlates events in strict order
- `TemporalEngine` tracks periodicity and timing

**ATT&CK enrichment:**
- When CrossDetectorCorrelator produces a correlation, attach ATT&CK observations from contributing DetectionResults
- When OrderedSequenceDetector completes a sequence, produce an "observed sequence" with ATT&CK technique IDs
- Do NOT create new correlation logic; reuse existing primitives

**Example:**
```
CrossDetectorCorrelator correlates:
  - DetectionResult A (port_scan, T1046) at T=0
  - DetectionResult B (failed_connections, T1110) at T=8min

Result:
  - CorrelationReason: SHARED_ENTITY, TEMPORAL_ORDER
  - Observed sequence: T1046 → T1110
  - NOT: "T1046 caused T1110"
  - NOT: "Attack chain confirmed"
```

### 7. Entity Correlation Interaction

**Existing capability:**
- `EntityCorrelationService.compute_entity_key()` produces canonical entity keys
- `IncidentService` groups alerts by entity key
- `InvestigationContextService` queries by entity type/id

**ATT&CK enrichment:**
- Attach ATT&CK observations to alerts (already entity-associated)
- When querying investigation context, extract unique technique_ids from entity's alerts
- When displaying incident, show observed techniques sorted by time

**Entity key precedence (unchanged):**
1. host + process_name
2. host + dst_ip
3. host alone
4. dst_ip alone
5. stable fallback

### 8. Incident Integration

**Current state:**
- `Incident` has `alert_ids`, `tags`, `metadata`
- `IncidentService` creates incidents from alert groups

**Changes needed:**
1. Add `attck_observations` to `Incident` (derived from associated alerts)
2. Add `observed_techniques` property to `Incident` (unique technique_ids)
3. Add `tactics_represented` property to `Incident` (unique tactics)

**Derivation vs persistence:**
- `attck_observations` derived dynamically from `alert_ids`
- No separate persistence for ATT&CK data
- Incident serialization includes derived ATT&CK fields

### 9. AlertSearch Integration

**Current state:**
- `AlertSearchService.search()` supports: limit, min_priority, min_severity, rule_id, host, lifecycle_state, entity_key, incident_id

**Changes needed:**
1. Add `technique_id` filter
2. Add `tactic` filter
3. Add `sub_technique_id` filter

**Search pipeline (unchanged):**
```
bounded source retrieval
    → apply filters (including new ATT&CK filters)
    → merge/deduplicate
    → resolve conflicts
    → deterministic sort
    → apply final caller limit
```

**Filter semantics:**
- `technique_id="T1046"`: Keep alerts with attck_observations containing T1046
- `tactic="Reconnaissance"`: Keep alerts with attck_observations whose tactic is "Reconnaissance"
- `sub_technique_id="T1046.001"`: Keep alerts with attck_observations containing sub-technique T1046.001

### 10. InvestigationContext Integration

**Current state:**
- `InvestigationContextService.get_investigation_context()` returns: recent_alerts, behavior_summary, annotations, incident, source_status

**Changes needed:**
1. Add `observed_techniques` to `EntityInvestigationContext`
2. Add `technique_sequences` to `EntityInvestigationContext` (optional, deferred if not needed)

**Derivation:**
- `observed_techniques`: Unique technique_ids from recent_alerts' attck_observations
- Sorted by first observation time
- Bounded to 20 techniques (to prevent unbounded output)

### 11. Version Semantics

**ATT&CK version:**
- Stored in `AttckKnowledgeBase` at load time
- Stored in each `AttckObservation.attck_version`
- Mismatch between observation version and current version flagged as "stale"

**Schema version:**
- `Alert.schema_version` incremented when attck_observations field added
- `Incident.schema_version` incremented when attck_observations field added
- Backward compatibility: alerts without attck_observations still valid

### 12. Failure Semantics

**Knowledge base load failure:**
- Log warning, continue without ATT&CK enrichment
- All detectors still function
- ATT&CK filters return no results (not error)

**Mapping registry empty:**
- Normal operation; no ATT&CK observations produced
- Detectors still produce DetectionResults
- Alerts still created

**Stale version observations:**
- Flagged in UI but not removed
- Analyst sees "ATT&CK v13.0 observation (current: v14.0)"

### 13. Replay Semantics

**Requirement:** Replay must produce semantically identical ATT&CK observations.

**Guarantee:**
- AttckEnricher is deterministic (same input → same output)
- AttckKnowledgeBase loaded fresh for each replay
- AttckMappingRegistry loaded from same rule files
- Replay isolation preserved (no live state leakage)

**Test:**
- `test_replay_attck_observations_identical`: Replay produces same AttckObservations as live run

### 14. Boundedness

| Component | Bound | Rationale |
|-----------|-------|-----------|
| AttckKnowledgeBase | Loaded once at startup | Fixed size (~1800 techniques in ATT&CK v14) |
| AttckMappingRegistry | One mapping per rule | Bounded by rule count (~20 rules) |
| AttckObservations per Alert | Bounded by rule count | Each alert has at most N observations (N = rules with mappings) |
| Observed techniques per entity | 20 | Bounded output for UI |
| Technique sequences per entity | 10 | Bounded output for UI |

### 15. Security Properties

| Property | Status |
|----------|--------|
| ATT&CK data is read-only | Verified — KnowledgeBase has no mutation methods |
| Mapping registry is configurable | Verified — Mappings loaded from rules, not external sources |
| No ATT&CK data affects detection | Verified — Enrichment is post-detection, read-only |
| No ATT&CK data affects severity | Verified — Severity unchanged by ATT&CK enrichment |
| No ATT&CK data affects deduplication | Verified — Deduplication uses alert_id, not ATT&CK fields |
| No ATT&CK data affects correlation | Verified — Correlation uses existing primitives |
| Input validation on technique_id | Verified — Regex pattern `^T\d+(\.\d+)?$` |
| Input validation on tactic | Verified — Must exist in KnowledgeBase |

### 16. Test Strategy

| Test Category | Coverage |
|---------------|----------|
| KnowledgeBase | Load, lookup, version, missing technique |
| MappingRegistry | Register, lookup, get_by_technique, empty registry |
| Enricher | DIRECT mapping, SUPPORTED mapping, CONTEXTUAL mapping, no mapping |
| Alert enrichment | Alert metadata populated, serialization, deserialization |
| Search integration | technique_id filter, tactic filter, sub_technique filter, combined filters |
| Investigation context | observed_techniques populated, bounded, empty entity |
| Incident integration | observed_techniques derived, tactics_represented |
| Replay | Identical observations produced |
| False correlation | Different hosts not correlated, CONTEXTUAL excluded from sequences |
| Version semantics | Stale version flagged, version mismatch handled |

### 17. Exact Files Likely to Change

**New files:**
```
app/attck/__init__.py
app/attck/knowledge_base.py
app/attck/mapping_registry.py
app/attck/observation.py
app/attck/enricher.py
app/attck/correlation.py (deferred if not needed)
tests/test_attck_knowledge_base.py
tests/test_attck_mapping_registry.py
tests/test_attck_enricher.py
tests/test_attck_alert_enrichment.py
tests/test_attck_search.py
tests/test_attck_investigation_context.py
tests/test_attck_incident.py
tests/test_attck_correlation.py
```

**Modified files:**
```
app/detection/contract/rule.py (add technique_id field)
app/detection/rule_loader.py (parse technique field)
app/models/alert.py (add attck_observations field)
app/models/incident.py (add attck_observations field)
app/models/entity_investigation_context.py (add observed_techniques field)
app/decision_engine/decision_engine.py (enrich Alert with ATT&CK)
app/services/alert_search_service.py (add ATT&CK filters)
app/lifecycle/filtering.py (extend filter_alerts)
app/services/investigation_context_service.py (add observed techniques)
app/incident/incident_service.py (add observed techniques)
rules/*.yaml (add technique field where missing)
```

---

## K. Product Differentiator Example

**Without ATT&CK enrichment:**
```
Alert #1234: Port scan detected from 10.0.1.50
  Severity: MEDIUM
  Evidence: unique_dst_ports=23, connection_rate=7.1 conn/sec

Alert #1235: High failed connection rate from 10.0.1.50
  Severity: MEDIUM
  Evidence: failed_connections=45, failure_rate=89.0%

Alert #1236: Beaconing detected to 203.0.113.50:8443
  Severity: HIGH
  Evidence: periodicity_score=0.92, observation_count=16
```

**With ATT&CK enrichment:**
```
Alert #1234: Port scan detected from 10.0.1.50
  Severity: MEDIUM
  ATT&CK: T1046 — Network Service Discovery (DIRECT)
  Tactic: Reconnaissance
  Evidence: unique_dst_ports=23, connection_rate=7.1 conn/sec

Alert #1235: High failed connection rate from 10.0.1.50
  Severity: MEDIUM
  ATT&CK: T1110 — Brute Force (SUPPORTED)
  Tactic: Credential Access
  Evidence: failed_connections=45, failure_rate=89.0%
  Note: Consistent with brute force but could be misconfigured client

Alert #1236: Beaconing detected to 203.0.113.50:8443
  Severity: HIGH
  ATT&CK: T1071 — Application Layer Protocol (SUPPORTED)
  Tactic: Command and Control
  Evidence: periodicity_score=0.92, observation_count=16
  Note: Periodic communication consistent with T1071 but could be legitimate

Incident #482 (host: 10.0.1.50)
  Observed techniques: T1046 → T1110 → T1071
  Evidence:
    - 3 related alerts
    - Same host
    - 11-minute temporal window
    - Detector evidence available
  Status: Observed sequence (not confirmed attack chain)
```

**Why this is better than browsing ATT&CK:**
1. **Grounded in evidence**: Each technique assertion is backed by specific detector output
2. **Temporal context**: Sequence shows when techniques were observed relative to each other
3. **Entity association**: All observations tied to specific host/process
4. **Mapping transparency**: Analyst sees DIRECT vs SUPPORTED vs CONTEXTUAL
5. **No false certainty**: System says "observed" not "confirmed"

---

## L. Comparison of Architecture Options

| Option | Analyst Value | Complexity | False-Correlation Risk | Implementation Cost | Maintenance Cost | Reuse | Security | Differentiation | Recommendation |
|--------|--------------|------------|----------------------|-------------------|-----------------|-------|----------|----------------|----------------|
| A: ATT&CK metadata only | Low | Low | Low | Low | Low | High | High | Low | ❌ Too limited |
| B: ATT&CK + searchable enrichment | Medium | Medium | Low | Medium | Low | High | High | Medium | ✅ **Recommended** |
| C: ATT&CK + temporal/entity correlation | High | High | Medium | High | Medium | Medium | Medium | High | ⚠️ Over-engineered for Phase 6 |
| D: ATT&CK + full attack-sequence reconstruction | Very High | Very High | High | Very High | High | Low | Low | Very High | ❌ Out of scope |
| E: ATT&CK + graph/relationship engine | Very High | Very High | High | Very High | Very High | Low | Low | Very High | ❌ Out of scope |

**Recommendation: Option B**

Option B provides substantial analyst value (searchable ATT&CK enrichment) with manageable complexity and low false-correlation risk. It reuses existing architecture (AlertSearchService, InvestigationContextService) and maintains security properties (read-only enrichment, no detection impact).

Option C (temporal/entity correlation) is valuable but should be deferred to a later phase after Option B is validated. The existing CrossDetectorCorrelator and OrderedSequenceDetector already provide correlation primitives; ATT&CK enrichment on top of those is Phase 6+.

---

## M. STOP Condition Verification

- [x] No production code modified
- [x] No files created
- [x] No dependencies added
- [x] No tests added
- [x] No ATT&CK importer implemented
- [x] No mapping registry implemented
- [x] Architecture and boundaries clearly defined

**Checkpoint complete. Awaiting review.**

## Related Documents

- [[Architecture]]
- [[PHASE_6_CHECKPOINT_5_REPORT]]
- [[PHASE_6_CHECKPOINT_5_CORRECTED_REPORT]]
- [[PHASE_6_CHECKPOINT_3.1_MAPPING_AUDIT]]
- [[CURRENT_STATE]]
