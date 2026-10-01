# Phase 6 Checkpoint 5 — Corrected Architecture Report

**Date**: 2026-09-07
**Phase**: 6 — ATT&CK-Enriched Correlation / Investigation
**Status**: ARCHITECTURE ONLY — NO IMPLEMENTATION
**Predecessor**: CP3.1 (ATT&CK Mapping & Evidence Gate — authoritative semantic contract)
**Correction pass**: CP5 FINAL CORRECTION — resolves 8 architectural issues identified in prior report. No code changes.

---

## Executive Summary

This checkpoint corrects the Phase 6 architecture before any implementation begins. All work is **planning only** — no production code, YAML, dependencies, or tests are modified. The architecture is grounded in actual code inspection of the current codebase (2040 tests passing, Phase 5.5 accepted).

**Core principle**: ATT&CK provides semantic context; ArgusProwl provides environmental evidence. The system must never conflate these two sources, and must never assert "confirmed attack" from evidence that only supports "observed behavior consistent with a technique."

---

## TODO 1 — Fix the Authoritative Mapping Source

### Problem with Previous Report

The previous report incorrectly conflated three distinct concepts:

```
YAML rule metadata          ← candidate/reference only (dead data)
explicit mapping registry   ← NOT YET DEFINED
approved mappings           ← the authoritative source
```

CP3.1 established that `metadata.mitre_attack` in YAML is **candidate/reference metadata**, NOT authoritative production mapping configuration.

### Corrected Architecture

```
Version-controlled ArgusProwl mapping registry
        ↓
approved rule-level mappings
        ↓
validated against ATT&CK knowledge
```

### Where Approved Mappings Live

**File**: `app/attck/mapping_registry.py` (new, to be implemented)

The mapping registry is a standalone Python module that:
- Loads approved mappings from a version-controlled YAML configuration file
- Validates each mapping against the ATT&CK knowledge layer
- Provides deterministic lookup by `(rule_id, technique_id)`
- Is the **single authoritative source** for ATT&CK mappings

### Who Owns Them

The mapping registry is owned by the `app/attck/` package. It is initialized during application startup via dependency injection. The registry is populated from a dedicated configuration file, NOT from YAML rule metadata.

### How They Are Versioned

Each mapping entry includes an `attck_version` field that records which ATT&CK version the mapping was validated against. The registry itself has no version — versioning is per-mapping, tied to the ATT&CK knowledge snapshot.

### How They Are Validated

On registry load:
1. Each `technique_id` is looked up in `AttckKnowledgeService`
2. If the technique exists, the mapping is accepted
3. If the technique does not exist, the mapping is rejected with a warning
4. Invalid `mapping_type` values cause registry load failure

### What Happens When YAML and Registry Disagree

**YAML `tactic`/`technique` top-level keys** are parsed by `RuleLoader` into `RuleDefinition`. These are **candidate metadata only** — they do NOT populate the mapping registry.

**YAML `metadata.mitre_attack`** is **not parsed** by the loader (verified from code). It is dead data.

The mapping registry is the **only** source of authoritative ATT&CK mappings. If a rule has YAML `technique: T1046` but no corresponding entry in the mapping registry, the rule has **no ATT&CK mapping**.

### What Happens for an Unmapped Rule

If no approved mapping exists for a rule:
- `AttckMappingRegistry.get_mappings(rule_id)` returns `[]`
- `AttckEnrichmentService.enrich()` produces no observations
- The alert is created normally, without ATT&CK enrichment
- No error is raised

### Role of YAML `technique`/`subtechnique` Fields

The top-level `technique` field in YAML rule files (e.g., `first_seen_host_process.yaml` has `technique: T1057`) is parsed by `RuleLoader` and stored in `RuleDefinition.technique`. This field serves as:
- **Documentation**: Human-readable indication of intended ATT&CK alignment
- **Candidate reference**: May be used by operators when building the mapping registry
- **NOT authoritative**: Does NOT automatically populate the mapping registry

The `metadata.mitre_attack` field in YAML is **not parsed** by the loader and serves no functional purpose in the current architecture. It may be retained for human reference but must not be promoted to authoritative status.

---

## TODO 2 — Do NOT Add ATT&CK to DetectionResult

### Problem with Previous Report

The previous report proposed adding `attck_observations` to `DetectionResult.metadata`. This violates the architectural boundary.

### Correct Decision

**DetectionResult MUST remain free of ATT&CK enrichment.**

The intended boundary is:

```
DetectionResult
    ↓
DecisionEngine
    ↓
Alert
    ↓
ATT&CK enrichment
```

DetectionResult is the output of the detection pipeline. It contains evidence, confidence, and severity — all derived from telemetry analysis. ATT&CK enrichment is semantic context applied **after** the alert is created.

### Code Inspection Evidence

From `app/models/detection_result.py`:
- `DetectionResult` is a frozen dataclass with `schema_version: int = 1`
- `metadata: dict[str, object]` is arbitrary bounded context
- No ATT&CK fields currently present
- Bumping schema_version to 2 merely for ATT&CK would be incorrect — ATT&CK is not part of detection

### Final Decision

**Do not add ATT&CK fields to DetectionResult.** Do not bump DetectionResult schema_version for ATT&CK.

ATT&CK enrichment happens on the Alert, not the DetectionResult. The enrichment service receives the DetectionResult as input (to access evidence and rule_id) but does not modify it.

---

## TODO 3 — Resolve Alert ATT&CK Representation

### Problem with Previous Report

The previous report simultaneously proposed:
1. `Alert.schema_version 2 → 3`
2. `Alert.metadata["attck_observations"]`

These are contradictory. If we use `metadata`, no schema bump is needed. If we add a top-level field, a schema bump is required.

### Code Inspection Evidence

From `app/models/alert.py`:
- `Alert` is a frozen dataclass with `slots=True`
- `schema_version: int = 2`
- `metadata: dict[str, object]` is the extensibility point
- `to_dict()` serializes all fields including metadata
- `from_dict()` deserializes all fields including metadata
- Existing alerts without ATT&CK data have `metadata = {}`

### Chosen Representation

**Use `Alert.metadata["attck_observations"]` — no schema bump required.**

Rationale:
1. `Alert` already uses `metadata` for extensibility (e.g., `behavioral_summary`, `baseline_evidence`)
2. Adding a top-level field would require `schema_version: 2 → 3` and changes to `to_dict()`/`from_dict()`
3. The `metadata` approach is backward-compatible: existing alerts without ATT&CK data remain valid
4. No schema version bump is needed

### AttckObservation Model

```python
@dataclass(frozen=True, slots=True)
class AttckObservation:
    technique_id: str
    subtechnique_id: str | None
    mapping_type: AttckMappingType
    attck_version: str
    source_rule_id: str
    source_detection_result_id: UUID
    evidence_reference: str
    entity_reference: str | None
    timestamp: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "technique_id": self.technique_id,
            "subtechnique_id": self.subtechnique_id,
            "mapping_type": self.mapping_type.value,
            "attck_version": self.attck_version,
            "source_rule_id": self.source_rule_id,
            "source_detection_result_id": str(self.source_detection_result_id),
            "evidence_reference": self.evidence_reference,
            "entity_reference": self.entity_reference,
            "timestamp": self.timestamp.isoformat(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "AttckObservation":
        return cls(
            technique_id=str(data["technique_id"]),
            subtechnique_id=data.get("subtechnique_id"),
            mapping_type=AttckMappingType(data["mapping_type"]),
            attck_version=str(data["attck_version"]),
            source_rule_id=str(data["source_rule_id"]),
            source_detection_result_id=UUID(str(data["source_detection_result_id"])),
            evidence_reference=str(data["evidence_reference"]),
            entity_reference=data.get("entity_reference"),
            timestamp=datetime.fromisoformat(data["timestamp"]),
        )
```

### Serialization/Deserialization

- **Serialization**: `AttckObservation.to_dict()` produces a JSON-serializable dict
- **Deserialization**: `AttckObservation.from_dict()` reconstructs the observation
- **Storage**: List of dicts stored in `Alert.metadata["attck_observations"]`
- **Backwards compatibility**: Existing alerts without this key load correctly (key is absent, not null)

### Schema Version

**No schema version bump required.** The `Alert.schema_version` remains 2.

### Immutability

`AttckObservation` is a frozen dataclass with `slots=True`, matching the immutability pattern of `Alert` and `DetectionResult`.

### Bounds

- Maximum observations per alert: bounded by number of mappings for the rule (typically 1-3)
- No unbounded growth risk

### Existing Alerts Without ATT&CK Data

Existing alerts remain valid. The `attck_observations` key is simply absent from their metadata. Search and investigation services handle this gracefully (empty observations when key is missing).

---

## TODO 4 — Fix Replay Semantics

### Problem with Previous Report

The previous report said "Replay uses current ATT&CK snapshot" while acknowledging historical replay can change. This is insufficient — it claims reproducibility while using a non-deterministic snapshot source.

### Corrected Design

Two distinct replay modes:

#### Historical Replay
Reproduce enrichment using the version originally associated with the alert.

```
Original alert
    ↓
read attck_version from Alert.metadata["attck_observations"]
    ↓
load matching local snapshot (by version)
    ↓
same mapping
    ↓
same enrichment
```

**Metadata required**: `attck_version` stored in each `AttckObservation` (already designed in TODO 3).

**Behavior when snapshot unavailable**: Fall back to current snapshot with a warning log. The enrichment may differ from the original, but the alert remains valid.

#### Current-Semantic Replay
Intentionally re-run enrichment using the currently selected ATT&CK snapshot.

```
Original alert (or fresh detection)
    ↓
use current AttckKnowledgeService snapshot
    ↓
same mapping
    ↓
current enrichment
```

**Use case**: Operators want to re-enrich historical alerts with the latest ATT&CK knowledge.

### Minimum Metadata for Version Identification

Each `AttckObservation` stores `attck_version: str`. This is the only metadata needed to identify which snapshot was used.

### Distinguishing the Two Modes

The replay engine accepts an optional parameter:

```python
class ReplayEngine:
    def run(
        self,
        *,
        use_historical_versions: bool = False,
    ) -> list[Alert]:
        ...
```

- `use_historical_versions=False` (default): Current-semantic replay
- `use_historical_versions=True`: Historical replay

### Behavior When Historical Snapshot Is Unavailable

1. Log warning: "Historical snapshot v{version} not found, falling back to current"
2. Proceed with current snapshot
3. Mark enriched alerts with current version (not original version)
4. This is acceptable — the alert is still valid, just re-enriched with newer knowledge

---

## TODO 5 — Establish Real Import Security Bounds

### Problem with Previous Report

The previous report claimed: "ATT&CK dataset is bounded because current Enterprise data is <1 MB". This is incorrect — dataset size is not a security bound. An attacker could craft a malicious STIX file of any size.

### Corrected Security Bounds

All bounds are enforced **before parsing**, on the raw input bytes.

| Bound | Value | Enforcement Point | Failure Behavior |
|-------|-------|-------------------|------------------|
| Maximum input bytes | 50 MB | `import_snapshot()` entry | Reject with `ValueError`, retain previous snapshot |
| Maximum STIX objects | 50,000 | Post-parse validation | Reject with `ValueError`, retain previous snapshot |
| Maximum technique count | 10,000 | Post-parse validation | Reject with `ValueError`, retain previous snapshot |
| Maximum tactic count | 100 | Post-parse validation | Reject with `ValueError`, retain previous snapshot |
| Maximum technique ID length | 12 chars (T1071.001) | Per-object validation | Reject with `ValueError`, retain previous snapshot |
| Maximum technique name length | 256 chars | Per-object validation | Reject with `ValueError`, retain previous snapshot |
| Maximum technique description length | 4096 chars | Per-object validation | Reject with `ValueError`, retain previous snapshot |
| Maximum snapshot file size | 50 MB | File system check before read | Reject with `ValueError`, retain previous snapshot |
| Maximum snapshot metadata size | 1 KB | Metadata validation | Reject with `ValueError`, retain previous snapshot |

### Where Each Bound Is Enforced

1. **Before parsing**: Input bytes length check (50 MB limit)
2. **During parsing**: STIX object count check (50,000 limit)
3. **After parsing**: Technique/tactic count checks, string length checks
4. **All rejections**: Retain previous snapshot, log error, return failure status

### Previous-Known-Good Snapshot Behavior

When import fails (for any reason):
- Previous snapshot remains active
- No partial state is committed
- Error is logged with details
- Operator must retry with corrected input

### Physical Storage Bounds

The 50 MB limit is an implementation bound, not a claim about ATT&CK dataset size. The actual ATT&CK Enterprise matrix is ~2-5 MB, but the bound exists to prevent malicious input, not because of expected data size.

---

## TODO 6 — Tighten Knowledge Status Semantics

### Problem with Previous Report

The previous report's status model had ambiguous boundaries between `EMPTY` and `UNAVAILABLE`.

### Corrected Status Model

```python
class AttckKnowledgeStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    """Valid active snapshot is loaded and operational."""

    EMPTY = "EMPTY"
    """No snapshot has ever been successfully installed.
    First startup with no snapshot file present."""

    DEGRADED = "DEGRADED"
    """Active snapshot is usable but the preferred/current snapshot failed,
    so a previous known-good snapshot is being used.
    Operator should be notified to update the snapshot."""

    UNAVAILABLE = "UNAVAILABLE"
    """ATT&CK was expected/required but no usable snapshot can be loaded.
    Both current and previous snapshots are corrupt or missing.
    Enrichment returns empty observations."""
```

### Distinction: EMPTY vs UNAVAILABLE

| Condition | Status |
|-----------|--------|
| First startup, no snapshot file | EMPTY |
| Snapshot file deleted | EMPTY |
| Configured snapshot path missing | EMPTY |
| Current snapshot corrupt, previous exists and is valid | DEGRADED |
| Current snapshot corrupt, no previous | UNAVAILABLE |
| Both current and previous corrupt | UNAVAILABLE |
| Malformed import fails validation | Retains previous (or EMPTY if none) |
| Unknown ATT&CK ID in mapping | Mapping rejected, status unchanged |
| Mapping exists but technique object absent | Mapping rejected at validation, status unchanged |

### Behavior Matrix

| Scenario | Status | Enrichment Behavior |
|----------|--------|---------------------|
| First startup, no snapshot | EMPTY | Empty observations |
| Configured snapshot missing | EMPTY | Empty observations |
| Corrupt current snapshot, valid previous | DEGRADED | Enrichment with previous snapshot |
| Valid previous snapshot | DEGRADED (until fixed) | Enrichment with previous snapshot |
| Both current and previous corrupt | UNAVAILABLE | Empty observations |
| Malformed import | Unchanged (retains previous or EMPTY) | No change to status |
| Unknown ATT&CK ID in mapping | Unchanged | Mapping rejected, other mappings valid |
| Mapping exists but technique absent | Unchanged | Mapping rejected at load time |

### Observability

Status is exposed via:
- `AttckKnowledgeService.get_status()` — returns current status
- Startup log message: `"ATT&CK knowledge status: AVAILABLE/EMPTY/DEGRADED/UNAVAILABLE"`
- Investigation context includes `attck_status` field

---

## TODO 7 — Fix Incident Evidence Preservation

### Problem with Previous Report

The previous report proposed deduplicating by `(technique_id, mapping_type)`. This is too lossy — it discards provenance from multiple alerts.

### Corrected Design

Incident-level ATT&CK summary preserves bounded provenance per technique.

#### Data Structure

```python
@dataclass(frozen=True, slots=True)
class AttckTechniqueSummary:
    technique_id: str
    subtechnique_id: str | None
    mapping_type: AttckMappingType
    attck_version: str
    observation_count: int
    source_alert_ids: tuple[str, ...]  # Bounded to 10
    source_evidence_references: tuple[str, ...]  # Bounded to 10
```

#### Derivation Logic

```python
def derive_attck_summaries(alerts: Sequence[Alert]) -> tuple[AttckTechniqueSummary, ...]:
    # Group observations by (technique_id, mapping_type)
    groups: dict[tuple[str, str], list[AttckObservation]] = {}
    for alert in alerts:
        for obs_dict in alert.metadata.get("attck_observations", []):
            obs = AttckObservation.from_dict(obs_dict)
            key = (obs.technique_id, obs.mapping_type.value)
            groups.setdefault(key, []).append(obs)

    # Build summaries
    summaries = []
    for (tech_id, mtype), observations in groups.items():
        # Sort by timestamp for deterministic ordering
        observations.sort(key=lambda o: o.timestamp)
        # Take bounded provenance (newest 10)
        bounded_obs = observations[-10:]
        summaries.append(AttckTechniqueSummary(
            technique_id=tech_id,
            subtechnique_id=bounded_obs[0].subtechnique_id,
            mapping_type=AttckMappingType(mtype),
            attck_version=bounded_obs[0].attck_version,
            observation_count=len(observations),
            source_alert_ids=tuple(str(o.source_detection_result_id) for o in bounded_obs),
            source_evidence_references=tuple(o.evidence_reference for o in bounded_obs),
        ))

    # Sort by technique_id for deterministic ordering
    summaries.sort(key=lambda s: s.technique_id)
    return tuple(summaries)
```

#### Properties

- **Deterministic ordering**: Sorted by `technique_id`, then by `timestamp` within each technique
- **Bounded provenance**: Maximum 10 source alerts and 10 evidence references per technique
- **Deduplicated display**: One summary per `(technique_id, mapping_type)` pair
- **Source provenance preserved**: Alert IDs and evidence references retained
- **Mapping type preserved**: `mapping_type` is a field on the summary
- **ATT&CK version preserved**: `attck_version` from the observations
- **No causal inference**: Summary is descriptive, not inferential

#### Incident Model Change

Add to `Incident`:
```python
@dataclass(frozen=True, slots=True)
class Incident:
    # ... existing fields ...
    attck_summaries: tuple[AttckTechniqueSummary, ...] = field(default_factory=tuple)
    attck_version: str | None = None
```

**No schema version bump** — new field with default value.

---

## TODO 8 — Remove Premature CLI Requirement

### Problem with Previous Report

The previous report made ATT&CK import CLI a required implementation checkpoint. This is premature — the import mechanism should be determined by architectural fit, not assumed.

### Corrected Decision

**Import is a service operation, not a CLI requirement.**

The ATT&CK import should be:
1. **Primary**: Service/API operation (`AttckKnowledgeService.import_snapshot()`)
2. **Optional**: CLI command for convenience (proposed, not required)
3. **Boundary**: Outside the runtime detection path

### Justification

- The existing project architecture uses service-based operations, not CLI for core functionality
- CLI is useful for operators but not architecturally required
- The import operation is a one-time/bootstrap operation, not part of runtime detection
- A CLI can be added later if operator workflow demands it

### Implementation Implication

Checkpoint 6.2 (ATT&CK Import/Validation) should focus on the service operation, not a CLI command. A CLI may be proposed as optional convenience.

---

## TODO 9 — Remove Premature File-Count Commitments

### Problem with Previous Report

The previous report committed to "10 new files, 9 modified files" as an architecture requirement. This is an implementation detail, not an architecture requirement.

### Corrected Decision

**Define responsibilities and interfaces, not file counts.**

The implementation checkpoint may choose file boundaries consistent with the existing repository structure. Only specify exact files when the current codebase makes the integration point necessary.

### Expected Responsibilities (Not File Counts)

| Responsibility | Likely Location | Rationale |
|---------------|-----------------|-----------|
| ATT&CK knowledge model | `app/attck/models.py` | New package for ATT&CK domain |
| ATT&CK knowledge service | `app/attck/knowledge_service.py` | New service |
| Mapping registry | `app/attck/mapping_registry.py` | New service |
| Enrichment service | `app/attck/enrichment_service.py` | New service |
| Mapping configuration | `config/attck_mappings.yaml` | New config file |
| Alert search filters | `app/lifecycle/filtering.py` | Existing file, extend |
| Investigation context | `app/services/investigation_context_service.py` | Existing file, extend |
| Incident model | `app/models/incident.py` | Existing file, extend |

Exact file boundaries will be determined during implementation.

---

## TODO 10 — Re-Evaluate RuleDefinition / DetectionRule

### Problem with Previous Report

The previous report identified ambiguity between `RuleDefinition` and `DetectionRule` but did not resolve it.

### Code Inspection Evidence

From `app/detection/contract/rule.py`:
```python
@dataclass(frozen=True, slots=True)
class DetectionRule:
    rule_id: str
    name: str
    description: str = ""
    version: int = MIN_RULE_VERSION
    enabled: bool = True
    severity: Severity = Severity.MEDIUM
    confidence: float = 0.7
    tags: tuple[str, ...] = ()
    tactic: str | None = None
    technique: str | None = None
    subtechnique: str | None = None  # <-- EXISTS
    references: tuple[str, ...] = ()
    author: str | None = None
    applicability: RuleApplicability = field(default_factory=RuleApplicability)
    conditions: LogicalExpression | Condition | None = None
    temporal: TemporalSpec | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
```

From `app/detection/rule_loader.py`:
```python
@dataclass(frozen=True, slots=True)
class RuleDefinition:
    rule_id: str
    detector: str
    enabled: bool
    parameters: dict[str, Any]
    path: Path
    confidence: float = 0.0
    version: int = 1
    tactic: str | None = None
    technique: str | None = None
    # NOTE: NO subtechnique field
```

### Resolution

| Object | Represents | Used By |
|--------|-----------|---------|
| `RuleDefinition` | Loaded rule configuration from YAML | RuleLoader, MappingRegistry |
| `DetectionRule` | Canonical detection contract | DetectionManager, tests |

The mapping registry should use `RuleDefinition` (the loaded configuration), not `DetectionRule` (the canonical contract).

### Should `subtechnique` Be Added to `RuleDefinition`?

**No.** CP3.1 approved mappings do not include any sub-technique mappings. All approved mappings are at the technique level (e.g., T1046, T1071, T1498).

Adding `subtechnique` to `RuleDefinition` would:
1. Require YAML schema change (all rule files)
2. Require loader change
3. Provide no value for current approved mappings

**Decision**: Defer adding `subtechnique` to `RuleDefinition` until an approved mapping requires it.

### What About YAML `technique` Field?

Some rules already have `technique: T1057` in YAML (e.g., `first_seen_host_process.yaml`). This is parsed by `RuleLoader` and stored in `RuleDefinition.technique`. This is fine — it's candidate metadata, not authoritative mapping.

---

## TODO 11 — Re-Evaluate ATT&CK Search Filters

### Problem with Previous Report

The previous report proposed 4 filters without evaluating each against real analyst value and architectural constraints.

### Filter Evaluation

| Filter | Analyst Value | Data on Alert | Bounded Filter | Preserves Phase 5.5 | Requires ATT&CK Knowledge | Verdict |
|--------|--------------|---------------|----------------|---------------------|--------------------------|---------|
| `technique_id` | High — primary search dimension | Yes (in observation) | Yes | Yes | No | **Include** |
| `subtechnique_id` | Medium — granularity when needed | Yes (in observation) | Yes | Yes | No | **Include** |
| `mapping_type` | High — distinguish DIRECT vs SUPPORTED | Yes (in observation) | Yes | Yes | No | **Include** |
| `tactic` | Medium — high-level categorization | Derived from technique | Yes | Yes | **Yes** (at enrichment time) | **Include** |

### Rationale for Including `tactic`

Although `tactic` requires ATT&CK knowledge to derive (technique → tactic lookup), this lookup happens at **enrichment time**, not at **search time**. The tactic is stored on the `AttckObservation` during enrichment, so search filtering does not require live ATT&CK knowledge access.

### Filter Implementation

Add to `filter_alerts()` in `app/lifecycle/filtering.py`:
- `technique_id: str | None = None`
- `subtechnique_id: str | None = None`
- `mapping_type: AttckMappingType | None = None`
- `tactic: str | None = None`

All filters use AND semantics with existing filters.

### Search Pipeline Preservation

The pipeline remains:
```
bounded source retrieval
    ↓
apply filters (including new ATT&CK filters)
    ↓
merge / deduplicate
    ↓
resolve conflicts
    ↓
deterministic sort
    ↓
final caller limit
```

No premature limiting is introduced.

---

## TODO 12 — Re-Evaluate Investigation Context

### Problem with Previous Report

The previous report proposed adding ATT&CK observations to investigation context but did not explicitly preserve the semantic categories.

### Corrected Design

Add to `EntityInvestigationContext`:
```python
@dataclass(frozen=True, slots=True)
class EntityInvestigationContext:
    # ... existing fields ...
    attck_observations: tuple[AttckObservation, ...] = field(default_factory=tuple)
    attck_status: AttckKnowledgeStatus = AttckKnowledgeStatus.UNAVAILABLE
```

### Semantic Categories Preserved

The investigation context exposes three derived views:
```python
observed_techniques = tuple(o for o in observations if o.mapping_type == AttckMappingType.DIRECT)
supporting_techniques = tuple(o for o in observations if o.mapping_type == AttckMappingType.SUPPORTED)
contextual_techniques = tuple(o for o in observations if o.mapping_type == AttckMappingType.CONTEXTUAL)
```

These are **not** collapsed into a single `techniques` list. Each has distinct semantics.

### Bounded Aggregation

- Maximum observations: bounded by alert count (typically < 100 per entity)
- Deterministic ordering: sorted by `timestamp`, then `technique_id`
- No unbounded growth

### ATT&CK Unavailable Behavior

- `attck_observations` = empty tuple
- `attck_status` = `UNAVAILABLE` (or `EMPTY` if no snapshot ever loaded)
- Existing context fields remain usable
- Analyst sees "ATT&CK knowledge unavailable" status

---

## TODO 13 — Preserve CP3.1 Mapping Semantics Exactly

The following mappings from CP3.1 are **preserved exactly**. No changes, no additions, no reinterpretations.

| Rule ID | Technique ID | Mapping Type | Source |
|---------|--------------|--------------|--------|
| port_scan | T1046 | DIRECT | rule_yaml |
| vertical_scan | T1046 | DIRECT | rule_yaml |
| horizontal_scan | T1046 | DIRECT | rule_yaml |
| syn_scan | T1046 | SUPPORTED | rule_yaml |
| syn_scan | T1498 | SUPPORTED | rule_yaml |
| connection_flood | T1498 | DIRECT | rule_yaml |
| failed_connections | T1110 | SUPPORTED | rule_yaml |
| beaconing_detector | T1071 | SUPPORTED | rule_yaml |
| long_connection | T1041 | SUPPORTED | rule_yaml |
| long_connection | T1071 | SUPPORTED | rule_yaml |
| event_count_correlation | T1110 | SUPPORTED | rule_yaml (ONLY when auth_failed filter) |
| first_seen_host_process | — | NONE | explicit_config |
| first_seen_src_dst | — | NONE | explicit_config |
| connection_flood | T1499 | NONE | explicit_config |

**Critical invariants preserved**:
- `SUPPORTED != DIRECT`
- `event_count_correlation` is NOT mapped to T1110 generically
- `first_seen_host_process` and `first_seen_src_dst` are NONE (not candidate mappings)
- `connection_flood` has BOTH T1498 DIRECT and T1499 NONE (different rules with same detector class)

---

## TODO 14 — Reconfirm the Security Boundary

The following invariants are **preserved exactly**:

```
Detection
    ↓
Decision
    ↓
Alert
    ↓
ATT&CK enrichment
    ↓
Analyst systems
```

ATT&CK MUST NOT influence:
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

**DecisionEngine remains unchanged.** ATT&CK enrichment is a separate post-decision step.

---

## TODO 15 — Reconfirm External ATT&CK Data Handling

The following architecture is **preserved exactly**:

```
Official ATT&CK STIX 2.1
    ↓
validated versioned local snapshot
    ↓
read-only knowledge service
```

Runtime detection must NOT:
- Call an external ATT&CK API per alert
- Depend on live internet connectivity
- Rebuild the entire ATT&CK ecosystem
- Introduce a graph database

Only import the minimum knowledge needed for Phase 6:
- Techniques (id, name, description, tactic)
- Tactics (id, name, description)
- Sub-techniques (id, parent, name, description)

---

## TODO 16 — Corrected Implementation Sequence

### Checkpoint 6.1 — ATT&CK Knowledge Model + Validated Snapshot

**Objective**: Implement `AttckKnowledgeService` with snapshot import and read-only access.

**Dependencies**: None

**Affected responsibilities**:
- New: `app/attck/models.py` (AttckTechnique, AttckTactic, AttckSnapshotMetadata)
- New: `app/attck/knowledge_service.py` (AttckKnowledgeService)
- New: `app/constants/attck.py` (AttckKnowledgeStatus, AttckMappingType)
- Config: `config/default.yaml` (add `attck` section)
- Config: `app/models/configuration.py` (add AttckConfig)

**API/model changes**:
- New `AttckKnowledgeService` with `import_snapshot()`, `get_technique()`, `get_status()`, `get_version()`
- New `AttckKnowledgeStatus` enum
- New `AttckConfig` dataclass

**Tests required later**:
- Valid STIX import
- Malformed STIX rejection
- Version extraction
- Deterministic lookup
- Status reporting
- Atomic swap
- Rollback to previous

**Security concerns**:
- Input validation (50 MB limit)
- Path traversal prevention
- STIX schema validation

**Acceptance criteria**:
- Can import STIX 2.1 JSON
- Can retrieve technique by ID
- Returns None for unknown IDs
- Status reporting correct
- Previous snapshot retained on failure

---

### Checkpoint 6.2 — Approved Mapping Registry

**Objective**: Implement `AttckMappingRegistry` with approved mappings from CP3.1.

**Dependencies**: 6.1

**Affected responsibilities**:
- New: `app/attck/mapping_registry.py` (AttckMappingRegistry, AttckMapping)
- New: `config/attck_mappings.yaml` (approved mappings configuration)
- Modify: `app/detection/rule_loader.py` (NO subtechnique change — deferred)

**API/model changes**:
- New `AttckMappingRegistry` with `register_mapping()`, `get_mappings()`, `get_mapping()`
- New `AttckMapping` dataclass
- New config file with approved mappings

**Tests required later**:
- Approved mappings loaded correctly
- Rejected mappings not loaded
- Unknown rules return None
- mapping_type preservation
- Validation against knowledge layer

**Security concerns**: None (configuration file, not external input)

**Acceptance criteria**:
- Registry loads approved mappings
- Lookup by (rule_id, technique_id) works
- Unknown rules return None
- CP3.1 mappings preserved exactly

---

### Checkpoint 6.3 — Post-Decision Alert Enrichment

**Objective**: Implement `AttckEnrichmentService` that enriches Alert with ATT&CK observations.

**Dependencies**: 6.1, 6.2

**Affected responsibilities**:
- New: `app/attck/enrichment_service.py` (AttckEnrichmentService, AttckObservation)
- Modify: `app/alerting/alert_manager.py` (call enrichment after DecisionEngine)
- Modify: `app/models/alert.py` (NO schema change — use metadata)

**API/model changes**:
- New `AttckEnrichmentService` with `enrich()` method
- New `AttckObservation` dataclass
- Alert.metadata gains optional `attck_observations` key

**Tests required later**:
- Matched detection → observation created
- Unmatched detection → no observation
- DIRECT mapping → observation with DIRECT type
- SUPPORTED mapping → observation with SUPPORTED type
- NONE mapping → no observation
- Missing ATT&CK object → no observation
- Evidence traceability
- ATT&CK unavailable → no enrichment, alert unchanged

**Security concerns**:
- Enrichment must not influence detection
- Enrichment must not change severity/confidence
- Enrichment failure must not fail alert creation

**Acceptance criteria**:
- Enrichment happens post-decision
- Alert schema_version unchanged
- Existing alerts remain valid
- Enrichment failure is graceful

---

### Checkpoint 6.4 — ATT&CK Search Integration

**Objective**: Extend `AlertSearchService` with ATT&CK filters.

**Dependencies**: 6.3

**Affected responsibilities**:
- Modify: `app/lifecycle/filtering.py` (add ATT&CK filters)
- Modify: `app/services/alert_search_service.py` (pass filters through)

**API/model changes**:
- `filter_alerts()` gains `technique_id`, `subtechnique_id`, `mapping_type`, `tactic` parameters
- `AlertSearchService.search()` gains same parameters

**Tests required later**:
- technique_id filter
- subtechnique_id filter
- mapping_type filter
- tactic filter
- Queue + persistence merge
- Deduplication
- Deterministic ordering
- Final limit semantics
- Degraded ATT&CK state

**Security concerns**: None (filters operate on existing alert data)

**Acceptance criteria**:
- Filters work correctly
- Pipeline remains bounded
- Deterministic ordering preserved
- Works when ATT&CK unavailable

---

### Checkpoint 6.5 — Investigation/Incident Integration

**Objective**: Add ATT&CK observations to investigation context and incident summaries.

**Dependencies**: 6.3

**Affected responsibilities**:
- Modify: `app/models/entity_investigation_context.py` (add attck fields)
- Modify: `app/services/investigation_context_service.py` (aggregate ATT&CK)
- Modify: `app/models/incident.py` (add attck_summaries field)
- Modify: `app/incident/incident_service.py` (derive summaries)

**API/model changes**:
- `EntityInvestigationContext` gains `attck_observations` and `attck_status`
- `Incident` gains `attck_summaries` and `attck_version`
- New `AttckTechniqueSummary` dataclass

**Tests required later**:
- Entity context with ATT&CK
- Incident context with ATT&CK
- Technique separation (DIRECT vs SUPPORTED)
- Bounded results
- ATT&CK unavailable
- Provenance preservation

**Security concerns**: None (read-only aggregation)

**Acceptance criteria**:
- Context includes ATT&CK observations
- Incident includes technique summaries
- Semantic categories preserved
- Bounded provenance

---

### Checkpoint 6.6 — Replay + Hardening

**Objective**: Ensure replay semantics are correct and harden edge cases.

**Dependencies**: 6.1-6.5

**Affected responsibilities**:
- Modify: `app/replay/replay_engine.py` (support historical replay)
- Modify: `app/attck/knowledge_service.py` (version-aware loading)

**API/model changes**:
- `ReplayEngine.run()` gains `use_historical_versions` parameter
- Knowledge service supports loading specific versions

**Tests required later**:
- Deterministic ATT&CK version behavior
- Same input → same enrichment
- Snapshot change → different enrichment (expected)
- Historical replay with missing snapshot (fallback)
- Current-semantic replay

**Security concerns**: None

**Acceptance criteria**:
- Historical replay reproduces original enrichment
- Current-semantic replay uses latest snapshot
- Fallback behavior is documented

---

## TODO 17 — Final Architecture Diagram

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                        OFFICIAL ATT&CK STIX 2.1                             │
│                           (external source)                                 │
│                                   ↓                                         │
│                        Import / Validation                                  │
│                        (50 MB limit, STIX schema check)                     │
│                                   ↓                                         │
│                        Versioned Local Snapshot                             │
│                        (attck_snapshot_v{version}.json)                     │
│                        + attck_snapshot_v{version}.meta.json                │
│                                   ↓                                         │
│                        Read-Only ATT&CK Knowledge Service                   │
│                        (AttckKnowledgeService)                              │
│                        Status: AVAILABLE / EMPTY / DEGRADED / UNAVAILABLE   │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     APPROVED MAPPING REGISTRY                               │
│                     (AttckMappingRegistry)                                  │
│                                                                             │
│  config/attck_mappings.yaml (version-controlled)                          │
│           ↓                                                                 │
│  Validates against ATT&CK knowledge layer                                   │
│           ↓                                                                 │
│  Deterministic lookup by (rule_id, technique_id)                            │
│           ↓                                                                 │
│  Returns AttckMapping (technique_id, mapping_type, attck_version)           │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                        LIVE DETECTION PIPELINE                              │
│                                                                             │
│  NormalizedEvent → FeatureExtractor → DetectionManager                     │
│                                      ↓                                      │
│                              DetectionResult (evidence, confidence)         │
│                              (NO ATT&CK fields)                             │
│                                      ↓                                      │
│                              DecisionEngine                                 │
│                              (unchanged — pure detection logic)             │
│                                      ↓                                      │
│                                   Alert                                     │
│                              (schema_version = 2, unchanged)                │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     ATT&CK ENRICHMENT (POST-DECISION)                       │
│                     (AttckEnrichmentService)                                │
│                                                                             │
│  Input: Alert + DetectionResult + RuleDefinition                           │
│           ↓                                                                 │
│  Lookup mapping from AttckMappingRegistry                                   │
│           ↓                                                                 │
│  Create AttckObservation (technique_id, mapping_type, attck_version, ...)   │
│           ↓                                                                 │
│  Store in Alert.metadata["attck_observations"]                              │
│           ↓                                                                 │
│  Enriched Alert (schema_version still = 2)                                  │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     ALERT QUEUE / PERSISTENCE                               │
│                                                                             │
│  AlertQueue (in-memory, bounded)                                           │
│  AlertPersistence (SQLite, bounded)                                        │
│                                                                             │
│  Both store Alert with attck_observations in metadata                       │
│  (no schema change, backward compatible)                                    │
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
│  + attck_observations (separated by mapping_type)                          │
│  + attck_status                                                             │
│                                                                             │
│  IncidentService                                                            │
│      ↓                                                                      │
│  + attck_summaries (bounded provenance)                                     │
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
│                     REPLAY                                                  │
│                                                                             │
│  ReplayEngine uses production pipeline                                     │
│  Two modes:                                                                 │
│    - Current-semantic: uses current ATT&CK snapshot                        │
│    - Historical: uses version from Alert.metadata["attck_observations"]     │
│                                                                             │
│  Deterministic: same snapshot + same input → same enrichment               │
└─────────────────────────────────────────────────────────────────────────────┘
                                   ↓
┌─────────────────────────────────────────────────────────────────────────────┐
│                     CONFIGURATION                                           │
│                                                                             │
│  config/default.yaml: attck section                                        │
│  - enabled: true/false                                                      │
│  - snapshot_path: path to snapshot file                                     │
│                                                                             │
│  config/attck_mappings.yaml: approved mappings                             │
│  - rule_id, technique_id, mapping_type, attck_version                      │
└─────────────────────────────────────────────────────────────────────────────┘
```

### Key Boundaries Shown

1. **Import/Update Boundary**: ATT&CK import is separate from detection pipeline
2. **Enrichment Boundary**: ATT&CK enrichment happens after DecisionEngine
3. **Correlation Boundary**: Existing correlation primitives are unchanged
4. **Replay Boundary**: Replay uses production pipeline with optional ATT&CK enrichment

### Entity Correlation

Entity correlation remains based on network/process identity, not ATT&CK:
- `host + process_name` → `"host:process"`
- `host + dst_ip` → `"host:dst_ip"`
- `host` alone → `"host:*"`
- `dst_ip` alone → `"*:dst_ip"`
- Fallback → `"unknown:{alert_id}"`

### Temporal Correlation

Temporal correlation remains based on time windows, not ATT&CK:
- Sliding windows with bounded keys
- Periodicity detection
- No ATT&CK awareness

### Replay

Replay has two modes:
- **Current-semantic**: Uses current ATT&CK snapshot
- **Historical**: Uses version from alert metadata

### Configuration

Configuration is separate from runtime detection:
- `attck.enabled`: Toggle ATT&CK services
- `attck.snapshot_path`: Location of snapshot file
- `attck_mappings.yaml`: Approved mappings (separate file)

### Import/Update Boundary

Import is outside the runtime detection path:
- One-time/bootstrap operation
- Not part of event processing
- Atomic swap on import
- Previous snapshot retained on failure

---

## RESOLVED DECISIONS

### 1. Mapping Authority

**Decision**: Single authoritative source — version-controlled `config/attck_mappings.yaml` loaded by `AttckMappingRegistry`.

YAML rule metadata (`tactic`, `technique`, `metadata.mitre_attack`) is candidate/reference only. It does NOT populate the mapping registry.

### 2. DetectionResult Ownership

**Decision**: DetectionResult remains free of ATT&CK enrichment.

ATT&CK enrichment happens on Alert, not DetectionResult. DetectionResult schema_version remains 1.

### 3. Alert Representation

**Decision**: `Alert.metadata["attck_observations"]` — no schema bump required.

Alert schema_version remains 2. AttckObservation is serialized to dict and stored in metadata.

### 4. Schema Versioning

**Decision**: No schema version bumps for Alert, DetectionResult, or Incident.

New fields use existing `metadata` dicts or have default values. Backward compatibility is preserved.

### 5. Replay Versioning

**Decision**: Two modes — current-semantic and historical.

Historical replay uses `attck_version` from alert metadata. Current-semantic replay uses the active snapshot. Fallback to current snapshot when historical version is unavailable.

### 6. Import Bounds

**Decision**: Real security bounds enforced before parsing.

- Maximum input bytes: 50 MB
- Maximum STIX objects: 50,000
- Maximum techniques: 10,000
- Maximum tactics: 100
- Maximum string lengths: 256 (name), 4096 (description)

### 7. Knowledge Statuses

**Decision**: Four-state model with clear semantics.

- AVAILABLE: Valid snapshot loaded
- EMPTY: No snapshot ever installed
- DEGRADED: Using previous known-good snapshot
- UNAVAILABLE: No usable snapshot

### 8. Incident Provenance

**Decision**: Bounded provenance per technique.

`AttckTechniqueSummary` preserves up to 10 source alerts and 10 evidence references per `(technique_id, mapping_type)` pair.

### 9. Import Mechanism

**Decision**: Service operation primary, CLI optional.

Import is a service operation (`AttckKnowledgeService.import_snapshot()`). CLI is not required.

### 10. RuleDefinition vs DetectionRule

**Decision**: Mapping registry uses RuleDefinition.

RuleDefinition is the loaded YAML configuration. DetectionRule is the canonical contract. No subtechnique field added to RuleDefinition (deferred).

### 11. ATT&CK Search Filters

**Decision**: Four filters included.

- `technique_id`: High analyst value
- `subtechnique_id`: Medium analyst value
- `mapping_type`: High analyst value
- `tactic`: Medium analyst value (looked up at enrichment time, stored on observation)

---

## MUST IMPLEMENT

The minimum required Phase 6 functionality:

1. **ATT&CK Knowledge Model**: `AttckKnowledgeService` with snapshot import, validation, and read-only access
2. **Approved Mapping Registry**: `AttckMappingRegistry` with CP3.1 mappings
3. **Post-Decision Enrichment**: `AttckEnrichmentService` that enriches Alert with ATT&CK observations
4. **Search Integration**: ATT&CK filters in `AlertSearchService`
5. **Investigation Integration**: ATT&CK observations in `EntityInvestigationContext`
6. **Incident Integration**: ATT&CK summaries in `Incident`
7. **Replay Support**: Historical and current-semantic replay modes

---

## MUST NOT IMPLEMENT

Explicit exclusions:

1. **No ATT&CK in DetectionResult**: DetectionResult remains free of ATT&CK enrichment
2. **No DecisionEngine changes**: DecisionEngine remains pure detection logic
3. **No severity/confidence changes**: ATT&CK must not influence severity or confidence
4. **No subtechnique in RuleDefinition**: Deferred until an approved mapping requires it
5. **No CLI requirement**: Import is a service operation; CLI is optional
6. **No file-count commitments**: Implementation chooses file boundaries
7. **No graph database**: ATT&CK relationships are semantic navigation, not graph traversal
8. **No ML anomaly detection**: Out of scope for Phase 6
9. **No autonomous attribution**: Out of scope for Phase 6
10. **No automatic remediation**: Out of scope for Phase 6
11. **No external API calls at runtime**: All ATT&CK data is local
12. **No YAML schema changes**: Existing rule files remain unchanged
13. **No schema version bumps**: Alert, DetectionResult, Incident schemas remain unchanged

---

## DEFER

Useful but nonessential functionality:

1. **Sub-technique support in RuleDefinition**: Deferred until an approved mapping requires it
2. **ATT&CK relationship navigation**: Parent/child technique traversal
3. **Observed technique sequence generation**: Requires correlation engine changes
4. **Cross-entity investigation pivots via ATT&CK**: Advanced analyst workflow
5. **Temporal correlation of ATT&CK observations**: Advanced analytics
6. **ATT&CK knowledge version comparison/diffing**: Operational tooling
7. **Multi-version ATT&CK snapshot support**: Only if historical replay requires it
8. **CLI for ATT&CK import**: Convenience feature, not architecturally required
9. **Stale snapshot warnings**: Operational monitoring
10. **ATT&CK knowledge auto-update**: Operational convenience

---

## ARCHITECTURAL INVARIANTS

The following invariants MUST be preserved:

```
1. SUPPORTED != DIRECT
   Mapping type is a structural field, not a UI wording difference.

2. ATT&CK does not make detections.
   Detection is based on telemetry evidence, not ATT&CK semantics.

3. ATT&CK does not change severity or confidence.
   Severity and confidence are derived from detection evidence only.

4. ATT&CK relationships do not establish causality.
   ATT&CK relationships are semantic navigation, not evidence of causality.

5. Mapping belongs to approved rule-level mappings.
   YAML metadata is candidate/reference only, not authoritative.

6. Existing YAML ATT&CK metadata is not authoritative.
   metadata.mitre_attack and top-level tactic/technique are not promoted.

7. Core detection works without ATT&CK.
   All detection pipelines function normally when ATT&CK is unavailable.

8. ATT&CK enrichment is post-decision.
   Enrichment happens after Alert creation, never before.

9. Evidence remains traceable.
   Each observation links back to source detection_result_id and evidence_reference.

10. Search remains bounded and deterministic.
    Same filters → same results, regardless of ATT&CK status.

11. Entity correlation remains explicit and bounded.
    Entity keys are based on network/process identity, not ATT&CK.

12. Replay semantics are explicitly versioned.
    Historical replay uses original version; current-semantic uses active snapshot.

13. External ATT&CK network access is not required at runtime.
    All ATT&CK data is local after import.

14. No graph database.
    ATT&CK knowledge is stored as JSON, not graph.

15. No ML.
    No machine learning models in Phase 6.

16. No autonomous attribution.
    ATT&CK enrichment provides context, not attribution.

17. No automatic remediation.
    ATT&CK enrichment does not trigger remediation actions.
```

---

## IMPLEMENTATION AUTHORIZATION

CP5 CORRECTION STATUS:
ACCEPTABLE

IMPLEMENTATION MAY BEGIN:
YES

FIRST AUTHORIZED CHECKPOINT:
6.1 ATT&CK Knowledge Model + Validated Snapshot

REMAINING BLOCKERS:
None. All 8 architectural issues resolved. CP3.1 semantics preserved. No production code modified. No YAML modified. No dependencies added. No tests added. No implementation files created.

## Related Documents

- [[Architecture]]
- [[PHASE_6_CHECKPOINT_5_REPORT]]
- [[PHASE_6_CHECKPOINT_4_ATTCK_ARCHITECTURE]]
- [[PHASE_6_CHECKPOINT_3.1_MAPPING_AUDIT]]
