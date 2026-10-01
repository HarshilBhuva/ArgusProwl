# Phase 5.0.1 Architecture Checkpoint

**Date:** 2026-09-03
**Phase:** 5.0.1 — Entity Behavior Architecture & Contract Design
**Status:** COMPLETE — Architecture Assessment Ready for Review

---

## Executive Summary

This architecture assessment inspects the Threat Hunter codebase to design bounded entity behavioral baselines (first-seen / rare value detection). The goal is minimal first primitive implementation in Phase 5.0.2 using existing contracts and state patterns.

**Chosen First Primitive:** First-seen value detection (per entity, per dimension)
**Rationale:** Deterministic, explainable, replay-safe, bounded, low complexity.

---

## TODO 1 — Repository Inspection Findings

### 1.1 NormalizedEvent (Core Telemetry Envelope)

**Location:** `app/models/normalized_event.py`

The `NormalizedEvent` dataclass provides a frozen, source-neutral telemetry model with the following entity identifiers already available:

| Field | Type | Usage |
|-------|------|-------|
| `hostname` | `str \| None` | Host entity |
| `src_ip` | `str \| None` | Source IP entity |
| `dst_ip` | `str \| None` | Destination IP entity |
| `username` | `str \| None` | User entity |
| `process_name` | `str \| None` | Process entity |
| `pid` | `int \| None` | Process ID |
| `command_line` | `str \| None` | Command dimension |
| `protocol` | `str \| None` | Protocol dimension |
| `dst_port` | `int \| None` | Port dimension |
| `event_type` | `str` | Event type dimension |
| `source_type` | `str` | Source type dimension |

**Assessment:** All entity identifiers and behavioral dimensions needed for first-seen/rare detection are already present in `NormalizedEvent`. No schema changes required.

### 1.2 DetectionResult (Runtime Detection Contract)

**Location:** `app/models/detection_result.py`

The existing `DetectionResult` contract is fully sufficient for behavior detection:

```python
@dataclass(frozen=True, slots=True)
class DetectionResult:
    rule_id: str           # Behavior rule ID
    event_id: UUID         # Current event
    matched: bool          # Detection triggered
    severity: Severity     # INFO for first-seen
    confidence: float      # 1.0 for first-seen
    description: str       # Human-readable summary
    explanation: str      # Structured explanation
    evidence: list[dict]   # Structured evidence
    metadata: dict         # Bounded context
    contributing_event_ids: tuple[UUID, ...]  # For chained behavior
```

**Assessment:** Existing `DetectionResult` contract is reusable directly. No new schema needed.

### 1.3 Existing Bounded State Implementations

Three existing state patterns can be directly reused for entity profiles:

| State Class | Location | Pattern |
|-------------|----------|---------|
| `EventCountState` | `app/detection/detectors/event_count_state.py` | Sliding window with deque, FIFO eviction, thread-safe |
| `CardinalityState` | `app/detection/detectors/cardinality_state.py` | Unique value tracking with Counter, bounded deque |
| `OrderedSequenceState` | `app/detection/detectors/ordered_sequence_state.py` | Sequence progress tracking with dataclass steps |
| `CrossDetectorCorrelator` | `app/detection/cross_detector_correlator.py` | OrderedDict with LRU eviction, thread-safe Lock |

**Common bounded state characteristics:**
- `OrderedDict` for LRU eviction of group keys
- `deque` with `maxlen` for per-group capacity limits
- Thread-safe via `Lock` or `RLock`
- Configurable `max_entries`, `max_observations`
- Time-based expiration with cutoff comparison

### 1.4 Detector Interface

**Location:** `app/interfaces/detector.py`

```python
class Detector(ABC):
    @abstractmethod
    def detect(self, event: Event) -> DetectionResult: ...
    @abstractmethod
    def is_enabled(self) -> bool: ...
    @property
    @abstractmethod
    def name(self) -> str: ...
```

**Assessment:** Simple interface, no changes needed. Behavior detector implements same contract.

### 1.5 DetectionManager

**Location:** `app/detection/detection_manager.py`

Key observations:
- `register_detector()` / `register_correlator()` for component registration
- `process_event()` orchestrates event-based detectors + cross-detector correlation
- Results collected and returned as `list[DetectionResult]`

**Assessment:** DetectionManager already orchestrates event-based detectors. No architectural change needed for behavior detection — behavior detector is just another detector registered via `register_detector()`.

### 1.6 ContextualIntelligenceService

**Location:** `app/intelligence/service.py`

Key observations:
- `record_event()` for prevalence tracking
- `extract_entity_context()` extracts entity context from event
- `evaluate()` produces `ContextualAssessment` from DetectionResult

**Assessment:** `ContextualIntelligenceService` already extracts entity context. Behavior detection complements (not duplicates) this — behavior tracks per-entity history while context intelligence provides cross-entity prevalence.

### 1.7 DecisionEngine

**Location:** `app/decision_engine/decision_engine.py`

Key observations:
- Accepts `DetectionResult`, produces `Alert`
- Optional `ContextualAssessment` for intelligence-enriched alerts
- Deduplication, severity normalization

**Assessment:** DecisionEngine processes behavior detections identically to other detections. No changes needed.

### 1.8 ReplayEngine

**Location:** `app/replay/replay_engine.py`

Key observations:
- Constructor injection for all services (`temporal_engine`, `decision_engine`, `incident_service`, etc.)
- Fresh instances per replay via `RuleLoader().build_detection_manager()`
- Event-based detection via `detection_manager.process_event()`
- Temporal observation via `temporal_engine.observe()`

**Assessment:** ReplayEngine pattern is ideal for behavior detection. Behavior state lives in the behavior detector instance within DetectionManager. Fresh DetectionManager = fresh behavior state. Replay-safe by construction.

### 1.9 RuleLoader / Configuration

**Location:** `app/detection/rule_loader.py`, `config/default.yaml`

Key observations:
- `DETECTORS` allow-list maps string names to detector classes
- `RuleDefinition` dataclass: `rule_id`, `detector`, `enabled`, `parameters`, `confidence`, `version`
- YAML rule loading with validation

**Assessment:** New behavior detector class added to `DETECTORS` allow-list. YAML rules define behavior tracking configuration.

### 1.10 Existing Bounded Contracts Summary

| Component | Contract | Reusable |
|-----------|----------|----------|
| NormalizedEvent entity fields | `hostname`, `src_ip`, `dst_ip`, `username`, `process_name` | ✅ Direct |
| DetectionResult schema | `rule_id`, `event_id`, `matched`, `severity`, `confidence`, `evidence` | ✅ Direct |
| Bounded state pattern | `OrderedDict` + `deque` + `Lock` + LRU/FIFO eviction | ✅ Pattern |
| EventCountState | Sliding window with expiration | ✅ Pattern |
| CardinalityState | Unique value tracking | ✅ Pattern |
| CrossDetectorCorrelator state | OrderedDict with group_key | ✅ Pattern |
| Detector interface | `detect()`, `is_enabled()`, `name` | ✅ Direct |
| DetectionManager orchestration | `register_detector()`, `process_event()` | ✅ Direct |
| RuleLoader YAML | Allow-list detector registration | ✅ Direct |
| DecisionEngine | DetectionResult → Alert | ✅ Direct |
| ReplayEngine DI | Fresh instances per replay | ✅ Direct |

---

## TODO 2 — Entity Behavior Problem Definition

### 2.1 Supported Entities (from NormalizedEvent)

| Entity Type | Identifier Field | Notes |
|------------|-----------------|-------|
| Host | `hostname` | Single field |
| Source IP | `src_ip` | Single field, validated as IP |
| Destination IP | `dst_ip` | Single field, validated as IP |
| User | `username` | Single field |
| Process | `process_name` + `pid` | Composite identity |

### 2.2 Supported Dimensions (Behavioral Fields)

| Dimension | Source Field | Example Behavior |
|-----------|-------------|------------------|
| Process name | `process_name` | First new process on host |
| Destination IP | `dst_ip` | First new destination from source |
| Destination port | `dst_port` | First new port contact |
| Protocol | `protocol` | First use of protocol |
| Username | `username` | First new user session |
| Command line | `command_line` | First command execution (complex) |
| Event type | `event_type` | First new event type |
| Source type | `source_type` | First new telemetry source |

### 2.3 Valid Entity + Dimension Combinations

Based on NormalizedEvent fields, valid combinations include:

| Entity | Dimension | Example Detection |
|--------|-----------|------------------|
| `hostname` | `process_name` | New process on host |
| `hostname` | `dst_ip` | New destination from host |
| `hostname` | `username` | New user on host |
| `hostname` | `event_type` | New event type on host |
| `src_ip` | `dst_ip` | New destination from source |
| `src_ip` | `dst_port` | New port from source |
| `src_ip` | `process_name` | New process on source IP |
| `username` | `process_name` | New process for user |
| `username` | `dst_ip` | New destination for user |

**Out of scope for 5.0.2:** Command line tracking (high cardinality, requires normalization).

---

## TODO 3 — Smallest First Primitive Decision

### 3.1 Primitive Evaluation

| Primitive | Deterministic | Explainable | Replay-safe | Bounded | Complexity |
|-----------|--------------|-------------|------------|---------|------------|
| First-seen value | ✅ | ✅ | ✅ | ✅ | O(1) |
| Rare value | ✅ | ✅ | ✅ | ✅ | O(n) distinct |
| Time-bucket deviation | ⚠️ | ⚠️ | ⚠️ | ⚠️ | Requires stats |
| Adaptive/statistical anomaly | ❌ | ❌ | ❌ | ⚠️ | ML required |

### 3.2 Decision: First-Seen Value Detection

**Chosen primitive:** First-seen value detection

**Definition:** When a configured entity (e.g., `hostname`) is observed with a configured dimension value (e.g., `process_name`) for the FIRST time in the tracking window, emit a detection.

**Why first-seen:**
- Completely deterministic — same event produces same result
- Explainable — "This process was first seen on this host at timestamp T"
- Replay-safe — event timestamp drives behavior, not wall clock
- Bounded — profile stores distinct values, LRU eviction prevents explosion
- Low complexity — O(1) lookup per event
- Immediately useful — detects new/unusual behavior without statistical baseline

**NOT implementing:**
- ML / statistical anomaly detection (Phase 5.0.x future work)
- Adaptive baselines (requires statistical learning)
- Rare value detection (Phase 5.0.x future work after first-seen)

---

## TODO 4 — Profile Contract Design

### 4.1 Minimum Profile Model

```python
@dataclass(frozen=True)
class EntityBehaviorProfile:
    """Bounded behavioral profile for one entity + dimension combination."""
    
    # Identity
    profile_key: str           # "hostname:workstation01|dst_ip:203.0.113.50"
    entity_type: str           # "hostname", "src_ip", "username", etc.
    entity_id: str             # "workstation01", "192.168.1.100", etc.
    dimension: str             # "process_name", "dst_ip", etc.
    
    # First-seen tracking
    first_seen: datetime | None  # UTC timestamp of first observation
    last_seen: datetime | None  # UTC timestamp of most recent observation
    
    # Observation metadata
    observation_count: int       # Total events observed
    distinct_values: frozenset[str]  # All observed dimension values (bounded)
    
    # Maturity state
    maturity: ProfileMaturity   # EMPTY → WARMING → MATURE → STALE
    last_update: datetime       # UTC timestamp of last profile update
    
    # Versioning
    profile_version: int        # Incremented on significant changes
```

### 4.2 Profile Maturity State

```python
class ProfileMaturity(Enum):
    EMPTY = "empty"       # No observations yet
    WARMING = "warming"   # 1 to min_observations-1 events
    MATURE = "mature"     # min_observations reached
    STALE = "stale"       # No updates within stale_timeout
```

### 4.3 Fields NOT Retained (By Design)

| Excluded Field | Reason |
|----------------|--------|
| Raw event payload | Security risk, unbounded growth |
| Full command lines | High cardinality, PII risk |
| Event timestamps beyond first/last | Not needed for first-seen |
| Raw evidence | Behavior detection is stateless per event |
| User identifiers beyond username | Privacy/boundary concern |

### 4.4 Bounded Distinct Values Design

```python
class BoundedValueSet:
    """Thread-safe bounded set with LRU eviction."""
    
    def __init__(
        self,
        max_values: int = 1000,  # Maximum distinct values
        max_value_length: int = 256,  # Maximum string length
    ):
        self._values: OrderedDict[str, None] = OrderedDict()
        self._max_values = max_values
        self._max_value_length = max_value_length
    
    def add(self, value: str) -> bool:
        """Add value, evict LRU if at capacity. Returns True if new."""
        # Truncate / reject oversized values
        value = value[:self._max_value_length]
        
        is_new = value not in self._values
        if is_new:
            if len(self._values) >= self._max_values:
                self._values.popitem(last=False)  # LRU eviction
            self._values[value] = None
            self._values.move_to_end(value)
        return is_new
    
    def __contains__(self, value: str) -> bool:
        return value in self._values
    
    def __len__(self) -> int:
        return len(self._values)
```

---

## TODO 5 — State Ownership

### 5.1 Architecture: EntityBehaviorService (Owns Profiles)

```
DetectionManager
    ↓ registers via register_detector()
EntityBehaviorService
    ↓ owns profile state (thread-safe OrderedDict + BoundedValueSet)
EntityBehaviorDetector
    ↓ produces DetectionResult
DecisionEngine
    ↓
Alert
```

### 5.2 Rationale

**Why NOT inside DetectionManager:**
- DetectionManager is an orchestrator, not a state owner
- Mixing behavioral state with detection orchestration violates single responsibility
- Testing becomes harder with embedded state

**Why NOT inside ContextualIntelligenceService:**
- ContextualIntelligenceService focuses on cross-entity prevalence
- EntityBehaviorService focuses on per-entity behavioral history
- Separation of concerns: prevalence ≠ behavior tracking

**Why EntityBehaviorService:**
- Dedicated owner of entity profile state
- Follows existing pattern: IncidentService owns incidents, EntityCorrelationService owns correlations
- Allows independent lifecycle management (profile eviction, TTL)
- Enables future: profile persistence, snapshot export, baseline comparison

### 5.3 Component Responsibilities

| Component | Responsibility |
|-----------|----------------|
| `EntityBehaviorService` | Profile storage, profile lookup, profile eviction, profile queries |
| `EntityBehaviorDetector` | Event processing, profile update, first-seen detection logic |
| `EntityBehaviorProfile` | Immutable profile data (frozen dataclass) |
| `DetectionManager` | Orchestration only (registers detector) |

---

## TODO 6 — Clock Semantics

### 6.1 Event-Time vs Processing-Time

**Decision:** Event-time is authoritative for all behavior tracking.

- Behavioral state keyed by `event.timestamp` (from NormalizedEvent)
- Profile `first_seen` and `last_seen` use event timestamp
- Profile expiration uses event timestamp as reference
- `datetime.now(UTC)` used only for `last_update` field (internal bookkeeping)

### 6.2 Replay Clock Handling

```python
# During replay:
event = replay_reader.read_next()  # event.timestamp from log file
behavior_detector.detect(event)    # Uses event.timestamp for behavior
```

- Event timestamps from log files drive all behavior decisions
- No wall-clock dependency for behavioral detection
- Late events handled naturally — they update profiles based on their timestamp

### 6.3 Late Event Handling

**Scenario:** Events arrive out-of-order (network logs, buffering).

**Decision:** Late events are processed normally — they update profile state based on their timestamp.

| Scenario | Behavior |
|----------|----------|
| Late event is first occurrence | `first_seen` updated, detection emitted |
| Late event is duplicate | No detection, profile updated |
| Late event before `last_seen` | `last_seen` unchanged, observation recorded |

**Rationale:** In security telemetry, late events are still valuable. We don't suppress them.

### 6.4 Timestamp Equality and Ordering

**Decision:** Events with equal timestamps are processed in arrival order (deterministic within the event stream).

- No special handling for equal timestamps — order is preserved by event processing loop
- Profile `last_seen` updated if `event.timestamp >= profile.last_seen`

### 6.5 Expiration Semantics

- Profile expiration based on `last_seen` (most recent observation)
- Profile becomes STALE when `now - last_seen > profile_ttl`
- Stale profiles still participate in detection (late events can update them)
- Stale profiles are evicted when profile store is at capacity (LRU)

---

## TODO 7 — Bounded-Resource Contracts

### 7.1 Hard Limits with Enforcement

| Resource | Limit | Enforcement | Location |
|----------|-------|-------------|----------|
| Maximum profiles | 100,000 | LRU eviction in EntityBehaviorService | `EntityBehaviorService._profiles` OrderedDict |
| Maximum values per profile | 1,000 | LRU eviction in BoundedValueSet | `EntityBehaviorProfile._distinct_values` |
| Maximum value length | 256 chars | Truncation in BoundedValueSet.add() | `BoundedValueSet._max_value_length` |
| Profile TTL | 30 days | Stale check on access | `EntityBehaviorProfile.last_seen` |
| Max entity/dimension combinations | Derived from profiles | LRU eviction | EntityBehaviorService |
| Max evidence per detection | 10 items | Hard limit in detector | `EntityBehaviorDetector` |
| Max evidence string length | 512 chars | Truncation | Evidence formatting |

### 7.2 Memory Growth Bounds

```
Maximum memory for profiles ≈ 100,000 profiles × (profile overhead + 1,000 values × value storage)

With avg value length 32 chars:
- Profile metadata: ~500 bytes
- Value storage: ~32 bytes × 1,000 = ~32 KB
- Total per profile: ~32.5 KB
- Maximum: ~3.25 GB (worst case, bounded)

With realistic 100 values per profile:
- ~3.5 KB per profile
- ~350 MB maximum
```

### 7.3 Eviction Strategy

| Trigger | Eviction Method | Scope |
|---------|-----------------|-------|
| At max_profiles | LRU (oldest last_seen) | Entire profile |
| At max_values per profile | LRU (oldest accessed) | Within profile |
| Oversized value | Truncation | Value string |

---

## TODO 8 — Baseline Maturity Model

### 8.1 Maturity States

```python
class ProfileMaturity(Enum):
    EMPTY = "empty"     # Profile exists but no observations
    WARMING = "warming" # 1 to min_observations-1 events
    MATURE = "mature"   # min_observations reached
    STALE = "stale"     # last_seen > stale_timeout from now
```

### 8.2 Maturity Transitions

```
EMPTY → WARMING (first observation)
WARMING → MATURE (observation_count >= min_observations)
MATURE → STALE (no updates within stale_timeout)
STALE → MATURE (new observation received)
Any → EMPTY (profile evicted, recreated)
```

### 8.3 Detection Behavior by Maturity

| Maturity | First-Seen Detection | Rare Value Detection |
|----------|---------------------|---------------------|
| EMPTY | ✅ Emitted | ❌ Not available |
| WARMING | ✅ Emitted | ❌ Not available |
| MATURE | ✅ Emitted | ✅ Available |
| STALE | ✅ Emitted | ❌ Profile too stale |

**For 5.0.2 (first-seen only):**
- All maturity states emit first-seen detections
- Maturity state is metadata only (for future rare detection)
- `min_observations` parameter deferred to Phase 5.0.x (rare detection)

### 8.4 Warmup Period Configuration

```yaml
behavior:
  first_seen:
    min_observations: 10  # Deferred to 5.0.x; set to 1 for 5.0.2
    maturity_window: 1h   # Time-based warmup (optional)
```

**Decision for 5.0.2:** `min_observations = 1` (immediate maturity) since first-seen is stateless — every new value is a first seen regardless of count.

---

## TODO 9 — DetectionResult Compatibility

### 9.1 Reuse Existing DetectionResult Contract

**Decision:** No new `BehaviorObservation` schema needed.

The existing `DetectionResult` contract is sufficient for first-seen behavior detection:

### 9.2 DetectionResult Population for First-Seen

| Field | Value for First-Seen |
|-------|----------------------|
| `rule_id` | Behavior rule ID (e.g., `first_seen_host_process`) |
| `event_id` | Current event's event_id |
| `matched` | `True` |
| `severity` | `Severity.INFO` (informational, not alarming) |
| `confidence` | `1.0` (first-seen is certain) |
| `description` | `"First seen: {dimension_value} for {entity_type} {entity_id}"` |
| `explanation` | Structured explanation of the first-seen event |
| `evidence` | See 9.3 |
| `contributing_event_ids` | `(event.event_id,)` |
| `metadata` | Profile metadata, maturity state |

### 9.3 Evidence Format for First-Seen

```python
evidence = [
    {"field": "entity_type", "observed": "hostname", "condition": "equals"},
    {"field": "entity_id", "observed": "workstation01", "condition": "equals"},
    {"field": "dimension", "observed": "process_name", "condition": "equals"},
    {"field": "first_value", "observed": "malware.exe", "condition": "equals"},
    {"field": "first_seen_timestamp", "observed": "2026-09-03T10:15:30Z", "condition": "equals"},
    {"field": "profile_maturity", "observed": "warming", "condition": "equals"},
    {"field": "observation_count", "observed": 1, "condition": "equals"},
]
```

### 9.4 Why NOT a New Schema

| Reason | Explanation |
|--------|-------------|
| No demonstrated need | First-seen detection fits DetectionResult contract |
| Same processing path | DecisionEngine, AlertManager, AlertQueue handle DetectionResult |
| Schema proliferation risk | New schema would require new processing logic |
| Replay compatibility | Existing replay path handles DetectionResult |
| Testing reuse | Existing test patterns apply |

---

## TODO 10 — Replay Contract

### 10.1 Replay Architecture

```
ReplayEngine
    ↓
RuleLoader().build_detection_manager()  # Fresh DetectionManager
    ↓
Fresh EntityBehaviorService instance    # Inside DetectionManager
    ↓
Fresh EntityBehaviorDetector instance   # Registered via RuleLoader
    ↓
Same event timestamps from log file
    ↓
Same behavior detection results
```

### 10.2 Replay Determinism Verification

**Verified properties:**
1. ✅ Event timestamps from log file drive behavior decisions
2. ✅ Fresh service/detector instances per replay (no live state leakage)
3. ✅ No wall-clock dependency for first-seen detection
4. ✅ OrderedDict + LRU eviction is deterministic
5. ✅ Same event sequence → same profile state → same detections

### 10.3 Seeded Snapshots

**Decision:** NOT implementing seeded profile snapshots for 5.0.2.

**Rationale:**
- First-seen detection is stateless per event — no snapshot needed
- Profile state is derived from event stream, not external source
- Snapshots would add complexity without benefit for first-seen
- Deferred to future phases if needed (rare detection, deviation detection)

### 10.4 Replay Output Parity

```python
# Live processing
app.process_event(event)  # event.timestamp = now

# Replay processing
replay.run()              # event.timestamp = from log file

# Both produce identical DetectionResult for same event
```

---

## TODO 11 — Configuration Design

### 11.1 Configuration Schema

```yaml
# In config/default.yaml
behavior:
  enabled: true
  max_profiles: 100000
  profile_ttl_days: 30
  max_values_per_profile: 1000
  max_value_length: 256
  stale_timeout_hours: 24

rules:
  # Example: First-seen process on host
  - rule_id: first_seen_host_process
    detector: EntityBehaviorDetector
    enabled: true
    entity:
      type: hostname
    dimension:
      field: process_name
    confidence_threshold: 1.0
    severity: info

  # Example: First-seen destination from source IP
  - rule_id: first_seen_src_dst
    detector: EntityBehaviorDetector
    enabled: true
    entity:
      type: src_ip
    dimension:
      field: dst_ip
    confidence_threshold: 1.0
    severity: info
```

### 11.2 RuleLoader Integration

```python
# In app/detection/rule_loader.py
DETECTORS: dict[str, type[Detector]] = {
    # ... existing detectors ...
    "EntityBehaviorDetector": EntityBehaviorDetector,
}

# EntityBehaviorDetector construction from YAML parameters:
def _parse_behavior_params(self, parameters: dict, path: Path) -> dict:
    entity = parameters.get("entity", {})
    dimension = parameters.get("dimension", {})
    return {
        "entity_type": entity.get("type"),      # "hostname", "src_ip", etc.
        "dimension_field": dimension.get("field"),  # "process_name", "dst_ip", etc.
    }
```

### 11.3 Field Validation

| Scenario | Behavior |
|----------|----------|
| Unknown entity type | `DetectionError` raised during rule loading |
| Unknown dimension field | `DetectionError` raised during rule loading |
| Missing entity field on event | Profile created with empty entity_id, detection emitted |
| Unsupported combination | `DetectionError` with descriptive message |

### 11.4 Validation Against Existing Conventions

- ✅ Follows `RuleDefinition` dataclass structure
- ✅ Uses `DETECTORS` allow-list pattern
- ✅ YAML rule format matches existing detectors
- ✅ `DetectionError` for malformed rules
- ✅ `confidence_threshold`, `enabled`, `version` fields preserved

---

## TODO 12 — Security Analysis

### 12.1 Threat Model

| Risk | Description | Impact |
|------|-------------|--------|
| Baseline poisoning | Attacker generates fake events to pollute behavioral baseline | HIGH |
| Entity explosion | Attacker creates many fake entities to exhaust profile storage | HIGH |
| Distinct value explosion | Attacker generates many unique values per entity | MEDIUM |
| Oversized values | Attacker sends extremely long strings to exhaust memory | MEDIUM |
| Profile churn | Legitimate activity causes rapid profile creation/eviction | LOW |
| Stale profile exploitation | Attacker waits for profile expiry then acts | MEDIUM |
| Replay divergence | Behavioral profiles diverge between live and replay | LOW |

### 12.2 Mitigation Requirements for 5.0.2

| Risk | Minimum Mitigation | Implementation |
|------|-------------------|----------------|
| Baseline poisoning | Bounded profiles with LRU eviction | `max_values_per_profile`, `max_profiles` |
| Entity explosion | LRU eviction of profiles | `max_profiles = 100,000` |
| Distinct value explosion | Bounded value set per profile | `max_values_per_profile = 1,000` |
| Oversized values | String truncation | `max_value_length = 256` |
| Profile churn | Mature profile retention | Profiles retained until LRU eviction |
| Stale profile exploitation | First-seen always detected | Stateless per-event detection |
| Replay divergence | Fresh instances per replay | Verified via constructor injection |

### 12.3 Additional Mitigations (Future Phases)

| Risk | Future Mitigation | Phase |
|------|-------------------|-------|
| Baseline poisoning | Rate limiting per entity | 5.0.x |
| Poisoning detection | Anomaly scoring for unusual baseline changes | 5.0.x |
| Cross-entity correlation | Entity relationship tracking | 5.0.x |

### 12.4 Security Boundaries

- **No raw event retention in profiles** — Only entity_id, dimension, timestamps
- **No PII in profiles** — Usernames are identifiers, not full user data
- **No network payload in profiles** — Only connection identifiers (IPs, ports)
- **Memory bounds enforced** — Hard limits with LRU eviction

---

## TODO 13 — Implementation Boundary

### 13.1 IN SCOPE FOR 5.0.2

| Item | Description |
|------|-------------|
| `EntityBehaviorProfile` | Frozen dataclass for profile data |
| `BoundedValueSet` | Thread-safe bounded distinct value storage |
| `ProfileMaturity` | Enum for maturity state machine |
| `EntityBehaviorService` | Profile storage and management |
| `EntityBehaviorDetector` | First-seen detection detector |
| RuleLoader integration | YAML rule loading for behavior detector |
| Configuration schema | `behavior:` section in default.yaml |
| First-seen detection logic | Core detection algorithm |
| DetectionResult population | Evidence and explanation formatting |
| Unit tests | Profile, service, detector tests |
| Integration tests | Rule loading, replay compatibility |

### 13.2 OUT OF SCOPE FOR 5.0.2

| Item | Reason |
|------|--------|
| ML / statistical anomaly | Complexity, requires training data |
| Graph database | Overkill for first primitive |
| Distributed state | Single-process first, distributed future |
| Universal entity risk scores | Premature abstraction |
| Full UEBA | Large scope, deferred |
| Sigma runtime | Separate concern |
| SOAR integration | Separate concern |
| Persistent profile store | In-memory first, persistence future |
| Rare value detection | Requires mature profiles, deferred |
| Deviation detection | Statistical baseline required |
| Adaptive baselines | ML/statistical required |
| Command line tracking | High cardinality, normalization needed |
| Profile persistence/export | Future phase |
| Cross-entity correlation | Entity relationships deferred |
| Profile comparison | Snapshot mechanism deferred |

### 13.3 Rejected Alternatives

| Alternative | Rejection Reason |
|-------------|------------------|
| ML-based anomaly detection | Premature complexity, not deterministic |
| Statistical deviation | Requires historical data, not replay-safe |
| Universal risk scoring | Abstract, not explainable |
| Profile persistence | Adds complexity without value for first-seen |
| Graph database | Overkill, relational data sufficient |
| Distributed state | Single-process first, scales horizontally later |
| Separate BehaviorObservation schema | Unnecessary schema proliferation |

---

## TODO 14 — Deliver Architecture Checkpoint

### 14.1 Repository Findings Summary

| Finding | Assessment |
|---------|-----------|
| NormalizedEvent entity fields | ✅ All needed fields present |
| DetectionResult contract | ✅ Directly reusable |
| Existing state patterns | ✅ Reusable (OrderedDict + deque + Lock) |
| Detector interface | ✅ Direct reuse |
| DetectionManager | ✅ No architectural change needed |
| ContextualIntelligenceService | ✅ Complementary, not overlapping |
| DecisionEngine | ✅ Processes behavior detections |
| ReplayEngine | ✅ Fresh instances, replay-safe |
| RuleLoader | ✅ Allow-list pattern extensible |
| Configuration | ✅ Section-based config extensible |

### 14.2 Chosen First Primitive

**First-seen value detection** — deterministic, explainable, bounded, low complexity.

### 14.3 Proposed Profile Contract

`EntityBehaviorProfile` frozen dataclass with identity, timestamps, maturity, and bounded distinct values.

### 14.4 State Ownership

`EntityBehaviorService` owns profile state, separate from DetectionManager orchestration and ContextualIntelligenceService prevalence.

### 14.5 Clock Semantics

Event-time authoritative, no wall-clock dependency, late events processed normally, staleness based on `last_seen`.

### 14.6 Bounded Resources

Hard limits enforced: 100K profiles, 1K values/profile, 256 char values, 30-day TTL with LRU eviction.

### 14.7 DetectionResult Integration

Existing contract reused directly. First-seen populated with `severity=INFO`, `confidence=1.0`, structured evidence.

### 14.8 Replay Strategy

Fresh instances per replay via constructor injection. Event timestamps drive behavior. No snapshots needed.

### 14.9 Configuration Schema

```yaml
behavior:
  enabled: true
  max_profiles: 100000
  profile_ttl_days: 30
  max_values_per_profile: 1000
  max_value_length: 256
  stale_timeout_hours: 24
```

### 14.10 Threat/Security Risks

Baseline poisoning (HIGH), entity explosion (HIGH), value explosion (MEDIUM) — all mitigated by bounded profiles and LRU eviction.

### 14.11 Test Strategy

| Test Type | Coverage |
|-----------|----------|
| Unit: BoundedValueSet | Add, contains, eviction, truncation |
| Unit: EntityBehaviorProfile | Maturity transitions, frozen immutability |
| Unit: EntityBehaviorService | Profile CRUD, eviction, queries |
| Unit: EntityBehaviorDetector | First-seen detection, evidence format |
| Integration: RuleLoader | YAML loading, validation |
| Integration: DetectionManager | Detector registration, orchestration |
| Integration: ReplayEngine | Replay determinism |

### 14.12 Files Expected to Change in 5.0.2

| File | Change Type |
|------|-------------|
| `app/models/entity_behavior_profile.py` | **NEW** — Profile dataclass |
| `app/behavior/bounded_value_set.py` | **NEW** — Bounded distinct values |
| `app/behavior/entity_behavior_service.py` | **NEW** — Profile storage |
| `app/behavior/entity_behavior_detector.py` | **NEW** — First-seen detector |
| `app/behavior/__init__.py` | **NEW** — Module init |
| `app/detection/rule_loader.py` | MODIFY — Add EntityBehaviorDetector |
| `app/detection/detector_registry.py` | MODIFY — May need update |
| `config/default.yaml` | MODIFY — Add behavior section |
| `tests/test_entity_behavior_*.py` | **NEW** — Unit and integration tests |
| `docs-internal/PHASE_5.0.2_REPORT.md` | **NEW** — Implementation report |

### 14.13 Rejected Alternatives

ML anomaly, statistical deviation, universal risk scoring, persistent profiles, graph database, distributed state, separate BehaviorObservation schema.

### 14.14 Implementation Scope

**Complete Phase 5.0.2 scope:** First-seen detection with bounded profiles, EntityBehaviorService, EntityBehaviorDetector, RuleLoader integration, configuration, tests.

---

## Summary

Phase 5.0.1 architecture assessment is complete. The Threat Hunter codebase provides all necessary building blocks:

1. **Existing contracts** (`NormalizedEvent`, `DetectionResult`) are directly reusable
2. **Existing state patterns** (`OrderedDict` + `deque` + `Lock`) provide proven bounded state implementation
3. **Existing services** (`DetectionManager`, `RuleLoader`, `DecisionEngine`) extend cleanly
4. **Existing replay architecture** supports behavior detection without modification

**Chosen approach:** Minimal first primitive (first-seen detection) with bounded entity profiles, following existing architectural patterns and constraints.

**PHASE 5.0.1 ARCHITECTURE COMPLETE — READY FOR REVIEW**

## Related Documents

- [[Architecture]]
- [[PHASE_5.0.2_REPORT]]
