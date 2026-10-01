# Phase 4.9.1 — Research/Design Report: Correlation Contract

**Date:** 2026-09-02
**Status:** DESIGN COMPLETE — STOP FOR REVIEW
**Scope:** Research/Design only. No production code changes.

---

## 1. Existing Contract Analysis

### 1.1 Pipeline Trace

The actual production pipeline is:

```
NormalizedEvent
    ↓
TemporalEngine.observe()          ← bounded state, per-(src_ip, dst_ip, dst_port)
    ↓
FeatureExtractor.extract()        ← sliding window aggregation → FeatureVector
    ↓
DetectionManager.process_feature_vector()
    ↓
Detector.detect(feature_vector)   ← BaseDetector (FeatureVector) or Detector (Event)
    ↓
DetectionResult                   ← immutable dataclass, frozen, slots
    ↓
ContextualIntelligenceService.evaluate(detection_result, event)
    ↓
ContextualAssessment              ← immutable dataclass, frozen, slots
    ↓
DecisionEngine.process_detection_result(detection_result, assessment)
    ↓
Alert                             ← immutable dataclass, frozen, slots
```

### 1.2 DetectionResult — Full Contract

```python
@dataclass(frozen=True, slots=True)
class DetectionResult:
    rule_id: str
    event_id: UUID
    matched: bool
    severity: Severity = Severity.INFO
    confidence: float = 0.0
    description: str = ""
    explanation: str = ""
    result_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    evidence: list[dict[str, object]] = field(default_factory=list)
    schema_version: int = 1
    version: int = 1
    contributing_event_ids: tuple[UUID, ...] = ()
    metadata: dict[str, object] = field(default_factory=dict)
```

**Validation constraints (from `__post_init__`):**
- `rule_id` must be non-empty
- `confidence` must be in `[0.0, 1.0]`
- `schema_version` and `version` must be positive
- `evidence` must be a list of dicts, each containing `field`, `observed`, `condition`
- `contributing_event_ids` must contain only UUIDs
- `metadata` must be a dict

**Key observation:** `contributing_event_ids` already exists and is validated. It is a `tuple[UUID, ...]` — immutable, ordered, and explicitly designed for multi-event correlation.

### 1.3 ContextualIntelligenceService — Input Contract

```python
def evaluate(
    self,
    detection_result: DetectionResult,
    event: NormalizedEvent | None = None,
) -> ContextualAssessment:
```

The service:
1. Extracts `EntityContext` from `detection_result.evidence` and optional `event`
2. Looks up prevalence and threat intel using the entity context
3. Fuses signals via `EvidenceFusionEngine.fuse()`

**No change to this contract is required for event-count correlation.** The service operates on `DetectionResult` fields that already exist (`evidence`, `event_id`, `rule_id`).

### 1.4 DecisionEngine — Input Contract

```python
def process_detection_result(
    self,
    detection_result: DetectionResult,
    assessment: ContextualAssessment | None = None,
) -> Alert | None:
```

The engine:
1. Checks `detection_result.matched` — returns `None` if false
2. Uses `assessment.severity` if present, otherwise normalizes from `detection_result.severity` + `confidence`
3. Copies `detection_result.evidence` into alert metadata
4. Deduplicates, correlates into groups, associates with incidents

**No change to this contract is required.** The engine only reads `matched`, `severity`, `confidence`, `evidence`, `rule_id`, `event_id`, and `result_id` — all fields that already exist on `DetectionResult`.

### 1.5 ReplayEngine — Contract

```python
def _process_replay_event(self, event: NormalizedEvent, ...) -> list[DetectionResult]
def _decide_alerts(self, event: NormalizedEvent, detection_results: list[DetectionResult], ...) -> list[Alert]
```

Replay:
1. Calls `temporal_engine.observe(event)` if present
2. Calls `feature_extractor.extract(event)` → `detection_manager.process_feature_vector()`
3. Calls `beaconing_detector.detect(event)` if present
4. For each matched result, calls `intelligence_service.evaluate()` then `decision_engine.process_detection_result()`

**Replay uses the same production pipeline.** No new contract is needed — any detector that produces `DetectionResult` works in replay automatically.

### 1.6 Existing Multi-Event Detectors

Two detectors already produce multi-event `DetectionResult` objects:

**BeaconingDetector** (uses `TemporalEngine`):
- Tracks observations in bounded temporal buckets
- Produces `DetectionResult` with `evidence` containing `observation_count`, `periodicity_score`, etc.
- `event_id` is the triggering event; no `contributing_event_ids` used (but could be)

**CorrelationDetector** (uses `EndpointCorrelator`):
- Already uses `contributing_event_ids` (line: `contributing = best.event_ids`)
- Already stores correlation metadata in `metadata` dict
- Already produces `DetectionResult` with aggregated counts

**PortScanDetector, FailedConnectionsDetector, SynScanDetector, HorizontalScanDetector, VerticalScanDetector** (all use `FeatureVector`):
- Aggregate over sliding windows in `FeatureExtractor`
- Produce `DetectionResult` with `event_id = feature_vector.vector_id`
- Do NOT use `contributing_event_ids` (but could)

### 1.7 TemporalEngine — Existing Bounded State

```python
class TemporalEngine:
    def __init__(
        self,
        max_keys: int = 10000,
        max_observations_per_key: int = 1000,
        window_duration: timedelta = timedelta(hours=1),
    )
    
    def observe(self, event: NormalizedEvent) -> None
    def get_analysis(self, dst_ip, dst_port=None, src_ip=None) -> dict[str, Any] | None
```

**Key properties:**
- LRU eviction when `max_keys` reached
- Time-based expiration on each `add()`
- Duplicate detection via `source_record_id` (replay) or `event_id`
- Thread-safe with `Lock`
- Key: `(src_ip or hostname, dst_ip, dst_port)` — host-isolated

---

## 2. DetectionResult Sufficiency Analysis

### 2.1 Can `event_id` represent the triggering event?

**Yes.** `event_id` is a `UUID` on every `NormalizedEvent`. For event-count correlation, the "triggering event" is the event that causes the threshold to be crossed (e.g., the 5th failed login). This is a single event with a single `event_id`.

**Caveat:** The triggering event is not known until the threshold is crossed. This is a state-management concern, not a contract concern. The detector can store the triggering event's ID and produce the `DetectionResult` when the threshold is met.

### 2.2 Can `contributing_event_ids` represent all contributing events?

**Yes, with one limitation.** `contributing_event_ids` is a `tuple[UUID, ...]`. For event-count correlation:
- It would contain the UUIDs of all events within the window that contributed to the count
- The tuple is immutable and ordered
- There is no explicit length limit in the dataclass, but practical limits exist (memory, serialization)

**Limitation:** If the window contains more events than can reasonably fit in a tuple (e.g., thousands), `contributing_event_ids` becomes unwieldy. However, for the **first primitive** (event-count correlation with small thresholds like 5–100), this is acceptable.

**Mitigation:** The `metadata` field can carry aggregate counts when `contributing_event_ids` is truncated, and the evidence list can carry the count directly.

### 2.3 Can evidence represent aggregated counts/cardinality/window information?

**Yes.** Evidence is a `list[dict[str, object]]` with `field`, `observed`, `condition`. Existing detectors already use this pattern:

```python
# PortScanDetector evidence (existing):
{"field": "unique_dst_ports", "observed": 25, "condition": ">= 10"}
{"field": "connection_rate", "observed": 3.5, "condition": ">= 1.0"}

# BeaconingDetector evidence (existing):
{"field": "observation_count", "observed": 16, "condition": "greater_than_or_equal"}
{"field": "periodicity_score", "observed": 0.92, "condition": "greater_than_or_equal"}
```

Event-count correlation evidence would follow the same pattern:
```python
{"field": "event_count", "observed": 5, "condition": ">= 5"}
{"field": "group_key", "observed": "10.0.0.1", "condition": "equals"}
{"field": "timespan_seconds", "observed": 240.0, "condition": "less_than_or_equal"}
```

### 2.4 Can metadata carry correlation-specific details?

**Yes.** `metadata` is an unrestricted `dict[str, object]`. Existing detectors already use it:

```python
# CorrelationDetector metadata (existing):
{
    "correlation_type": "endpoint_network",
    "observation_count": 5,
    "first_seen": "2024-01-01T00:00:00Z",
    "last_seen": "2024-01-01T00:05:00Z",
    "direction": "outbound",
    "source_types": ["sysmon", "zeek"],
}
```

Event-count correlation metadata could carry:
```python
{
    "correlation_type": "event_count",
    "group_by": ["src_ip"],
    "count": 5,
    "threshold": 5,
    "window_start": "2024-01-01T00:00:00Z",
    "window_end": "2024-01-01T00:05:00Z",
    "rule_version": 1,
}
```

### 2.5 Can ContextualIntelligenceService consume this unchanged?

**Yes.** The service only reads:
- `detection_result.evidence` → for entity context extraction
- `detection_result.rule_id` → for categorization
- `detection_result.confidence` → for fusion weighting

All of these fields exist and are populated correctly by event-count correlation detectors.

### 2.6 Can DecisionEngine consume it unchanged?

**Yes.** The engine only reads:
- `detection_result.matched` → for filtering
- `detection_result.severity` → for alert severity
- `detection_result.confidence` → for legacy severity normalization
- `detection_result.evidence` → for alert metadata
- `detection_result.rule_id` → for alert source
- `detection_result.event_id` → for alert metadata

All of these fields exist and are populated correctly.

### 2.7 Can ReplayEngine reproduce it unchanged?

**Yes.** Replay uses the same pipeline:
1. Events are parsed and normalized (same as live)
2. `temporal_engine.observe()` is called (same as live)
3. `detection_manager.process_feature_vector()` is called (same as live)
4. `intelligence_service.evaluate()` is called (same as live)
5. `decision_engine.process_detection_result()` is called (same as live)

The only requirement is that the correlation state is **fresh per replay** (no live state leakage). This is already the pattern for `TemporalEngine` and `EndpointCorrelator` — they are constructed per-replay when isolated services are provided.

### 2.8 Conclusion: DetectionResult IS Sufficient

**No new `CorrelatedDetection` domain object is necessary.**

The existing `DetectionResult` contract already supports:
- Single triggering event (`event_id`)
- Multiple contributing events (`contributing_event_ids`)
- Aggregated counts and window information (`evidence`)
- Correlation-specific metadata (`metadata`)
- Full compatibility with `ContextualIntelligenceService`
- Full compatibility with `DecisionEngine`
- Full compatibility with `ReplayEngine`

The `CorrelationDetector` already demonstrates this pattern in production code (lines 100–150 of `correlation_detector.py`).

---

## 3. ContextualIntelligenceService Compatibility

### 3.1 Current Input Contract

```python
def evaluate(
    self,
    detection_result: DetectionResult,
    event: NormalizedEvent | None = None,
) -> ContextualAssessment:
```

### 3.2 What the Service Reads

1. `detection_result.evidence` → extracts `hostname`, `process_name`, `pid`, `username`, `destination`, `destination_port`, `domain`
2. `event` → provides the same fields directly
3. `detection_result.rule_id` → determines evidence category ("temporal" vs "detector")
4. `detection_result.confidence` → base confidence for fusion

### 3.3 What Would Change for Event-Count Correlation

**Nothing.** The service would read:
- `evidence` → same format, same fields
- `rule_id` → could be `"event_count_brute_force"` or similar
- `confidence` → computed by the detector, same range `[0.0, 1.0]`

The service would produce a `ContextualAssessment` with:
- `entity_context` → extracted from evidence/event
- `supporting_evidence` → prevalence + threat intel signals
- `contradictory_evidence` → benign infrastructure discounts
- `final_confidence` → fused score

### 3.4 Conclusion

**No changes to `ContextualIntelligenceService` are required.**

---

## 4. DecisionEngine Compatibility

### 4.1 Current Input Contract

```python
def process_detection_result(
    self,
    detection_result: DetectionResult,
    assessment: ContextualAssessment | None = None,
) -> Alert | None:
```

### 4.2 What the Engine Reads

1. `detection_result.matched` → filter non-matches
2. `detection_result.severity` → legacy severity normalization
3. `detection_result.confidence` → legacy severity normalization
4. `detection_result.evidence` → enrich alert metadata
5. `detection_result.rule_id` → alert source, dedup key
6. `detection_result.event_id` → alert metadata
7. `assessment` → override severity, add contextual fields

### 4.3 What Would Change for Event-Count Correlation

**Nothing.** The engine would receive:
- `matched=True` → proceed to alert creation
- `severity` → set by detector or assessment
- `confidence` → computed by detector
- `evidence` → structured list with count, group_key, timespan
- `rule_id` → alert source
- `event_id` → triggering event

### 4.4 Deduplication Key

The current dedup key is:
```python
key_data = f"{detection_result.rule_id}:{src_ip}"
```

For event-count correlation, this would naturally group by `(rule_id, src_ip)`, which is correct behavior.

### 4.5 Correlation Groups

The current correlation groups alerts by entity context (host, process, destination). Event-count correlation alerts would be grouped the same way.

### 4.6 Conclusion

**No changes to `DecisionEngine` are required.**

---

## 5. CorrelationEngine Boundary

### 5.1 Model A: Raw Events → CorrelationEngine → DetectionResult

```
Raw Events
    ↓
CorrelationEngine
    ↓
DetectionResult
```

**Problem:** This bypasses the existing detector pipeline. Detectors like `BeaconingDetector` and `CorrelationDetector` already exist and produce `DetectionResult`. Model A would duplicate their functionality.

**Verdict:** Reject.

### 5.2 Model B: Raw Events → Detectors → DetectionResult → CorrelationEngine → DetectionResult

```
Raw Events
    ↓
Detectors
    ↓
DetectionResult
    ↓
CorrelationEngine
    ↓
DetectionResult
```

**Problem:** This implies a two-stage detection where the first stage produces intermediate `DetectionResult` objects that are then re-correlated. This is not how the existing pipeline works. The existing `CorrelationDetector` reads from `EndpointCorrelator` state, not from other `DetectionResult` objects.

**Verdict:** Reject for event-count correlation. This model might be useful for cross-detector correlation in the future, but not for the first primitive.

### 5.3 Model C: Raw Events → Detectors → DetectionResult → CorrelationEngine → CorrelatedDetection

```
Raw Events
    ↓
Detectors
    ↓
DetectionResult
    ↓
CorrelationEngine
    ↓
CorrelatedDetection
```

**Problem:** This requires a new domain object (`CorrelatedDetection`) and changes to `ContextualIntelligenceService` and `DecisionEngine` to accept it. This violates the principle of using existing contracts when sufficient.

**Verdict:** Reject. `DetectionResult` is sufficient.

### 5.4 Recommended Model: Event-Count Detector

```
Raw Events
    ↓
EventCountCorrelationDetector (new)
    ↓
DetectionResult
```

This is a **detector**, not a post-processing engine. It:
1. Maintains bounded state (like `TemporalEngine`)
2. Observes events as they arrive
3. Produces `DetectionResult` when thresholds are met
4. Integrates into the existing `DetectionManager` pipeline

**This is Model B-lite:** The "correlation" happens inside the detector, not as a separate stage. The detector is registered with `DetectionManager` like any other detector.

### 5.5 Why This Model Fits

1. **Consistency:** All existing detectors (`BeaconingDetector`, `PortScanDetector`, etc.) produce `DetectionResult`. A new event-count detector would follow the same pattern.
2. **State management:** The detector maintains its own bounded state (like `TemporalEngine`), isolated from other detectors.
3. **Replay compatibility:** The detector works in replay because it receives `NormalizedEvent` objects and produces `DetectionResult`.
4. **No new contracts:** No new domain objects, no changes to existing services.
5. **Extensibility:** Future correlation types (cardinality, ordered sequences) can be added as separate detectors.

---

## 6. Event-Count Semantics

### 6.1 Input Event

A `NormalizedEvent` with at least:
- `src_ip` (for grouping)
- `timestamp` (for windowing)
- `event_type` or `attributes` (for filtering)

### 6.2 Match Definition

A match occurs when:
1. Events are grouped by `group_by` keys (e.g., `src_ip`)
2. Within each group, events are filtered by optional criteria (e.g., `event_type == "connection_failed"`)
3. The count of events within the time window exceeds `count`
4. The time span of events is within `timespan`

### 6.3 Grouping Key

The grouping key is constructed from `group_by` fields on `NormalizedEvent`:
```python
group_key = (
    event.src_ip,           # if "src_ip" in group_by
    event.dst_ip,           # if "dst_ip" in group_by
    event.hostname,         # if "hostname" in group_by
    # ... etc
)
```

**Host isolation is enforced:** The grouping key must include a host identifier (`src_ip` or `hostname`) to prevent cross-host contamination.

### 6.4 Threshold Trigger

The threshold triggers when:
```python
if event_count >= rule.count and time_span <= rule.timespan:
    produce_detection_result()
```

### 6.5 Repeated Triggering

**Question:** Can the same event trigger multiple detections?

**Answer:** No. Each event is observed once. The detector tracks state per group key and produces one `DetectionResult` per threshold crossing. Subsequent events within the same window do not produce additional detections (unless the window expires and resets).

### 6.6 Overlapping Windows

**Question:** Are overlapping windows allowed?

**Answer:** Yes, but with a sliding window approach:
- Events are added to the window as they arrive
- Expired events are removed (older than `timespan`)
- The threshold is checked on each new event
- A detection is produced when the threshold is first crossed
- No duplicate detection for the same window

### 6.7 contributing_event_ids Content

```python
contributing_event_ids = tuple(
    event.event_id for event in window_events
)
```

This contains all events within the window that contributed to the count. For a threshold of 5, this would contain 5 UUIDs.

### 6.8 Duplicate Events

Duplicate events (same `source_record_id`) are ignored, following the same pattern as `TemporalBucket.add()`:
```python
if observation.source_record_id in seen_ids:
    return False  # duplicate
```

### 6.9 Window Expiration

Window expiration is time-based:
```python
cutoff = current_time - timespan
expired_events = [e for e in events if e.timestamp < cutoff]
events = [e for e in events if e.timestamp >= cutoff]
```

When the window expires, the group key can be removed from state (or retained with empty observations).

---

## 7. Bounded State Model

### 7.1 State Structure

```python
@dataclass
class EventCountState:
    group_key: tuple[str, ...]
    observations: deque[NormalizedEvent]  # time-ordered
    window_duration: timedelta
    max_observations: int
```

### 7.2 Group Key

```python
group_key = (
    event.src_ip,           # required for host isolation
    event.dst_ip or "",     # optional
    event.hostname or "",   # optional fallback
)
```

**Minimum:** `src_ip` (or `hostname` if `src_ip` is unavailable).

### 7.3 Time-Ordered Observations

Observations are stored in a `deque` ordered by `timestamp`. New events are appended to the right. Expired events are removed from the left.

### 7.4 Window Expiration

On each `observe()` call:
1. Calculate cutoff: `current_time - window_duration`
2. Remove events older than cutoff from the left
3. Check threshold against remaining events

### 7.5 Maximum Global Keys

**Proposed value:** 10,000 (same as `TemporalEngine.max_keys`)

**Justification:** 
- Each key represents a unique group (e.g., a unique `src_ip`)
- 10,000 keys allows tracking 10,000 unique source IPs
- This is consistent with existing bounded state in `TemporalEngine`
- LRU eviction is used when the limit is reached

### 7.6 Maximum Events Per Key

**Proposed value:** 1,000 (same as `TemporalEngine.max_observations_per_key`)

**Justification:**
- Each key tracks events for a single group
- 1,000 events per key allows tracking high-frequency sources
- This is consistent with existing bounded state
- Oldest events are evicted when the limit is reached

### 7.7 Maximum Window Duration

**Proposed value:** Configurable, default 5 minutes (`timedelta(minutes=5)`)

**Justification:**
- Event-count correlation is typically short-window (brute force, scanning)
- 5 minutes is a reasonable default for most correlation rules
- Longer windows (e.g., 1 hour) can be configured for slow-and-low attacks
- The window duration is a rule parameter, not a global constant

### 7.8 Expiration Behavior

When global capacity is reached:
- **LRU eviction:** The oldest (least recently used) key is removed
- **Observability:** A metric is incremented (`correlation_state_evictions`)
- **No data loss:** Events in evicted keys are lost, but new events for those keys will create new state

When per-key capacity is reached:
- **Oldest eviction:** The oldest observations are removed from the left
- **Observability:** A metric is incremented (`correlation_observation_evictions`)
- **No data loss:** New events are still accepted

### 7.9 Concurrency Model

**Thread-safe with `Lock`:**
```python
class EventCountCorrelator:
    def __init__(self):
        self._state: dict[tuple[str, ...], EventCountState] = {}
        self._lock = Lock()
    
    def observe(self, event: NormalizedEvent) -> None:
        with self._lock:
            # ... state management ...
```

This is consistent with `TemporalEngine` and `EndpointCorrelator`.

---

## 8. Capacity/Eviction Policy

### 8.1 Global Key Limit

**Policy:** LRU eviction when `len(state) >= max_keys`

**Implementation:**
```python
if len(self._state) >= self._max_keys:
    # Evict least recently used key
    self._state.popitem(last=False)
    self._metrics.evictions += 1
```

**Justification:** LRU eviction is simple, effective, and consistent with `TemporalEngine`. It prevents high-cardinality attacks by evicting keys that are no longer receiving events.

### 8.2 Per-Key Observation Limit

**Policy:** FIFO eviction when `len(observations) >= max_observations`

**Implementation:**
```python
if len(state.observations) >= state.max_observations:
    state.observations.popleft()
    self._metrics.observation_evictions += 1
```

**Justification:** FIFO eviction is appropriate because observations are time-ordered. Oldest events are least relevant for threshold detection.

### 8.3 Window Expiration

**Policy:** Remove expired events on each `observe()` call

**Implementation:**
```python
cutoff = event.timestamp - state.window_duration
while state.observations and state.observations[0].timestamp < cutoff:
    state.observations.popleft()
```

**Justification:** Lazy expiration (on access) is more efficient than periodic cleanup. It ensures state is always current.

### 8.4 Observability

Metrics to track:
- `correlation_state_keys`: Current number of active keys
- `correlation_state_evictions`: Number of keys evicted due to global limit
- `correlation_observation_evictions`: Number of observations evicted due to per-key limit
- `correlation_detections`: Number of detections produced
- `correlation_threshold_crossings`: Number of times thresholds were crossed

---

## 9. Security/Resource-Exhaustion Analysis

### 9.1 High-Cardinality Attack

**Attack:** Attacker generates 1,000,000 events with unique `src_ip` values.

**Impact:** Each unique `src_ip` creates a new state key. Without bounds, this could exhaust memory.

**Mitigation:**
- **Global key limit:** `max_keys=10,000` prevents more than 10,000 active keys
- **LRU eviction:** Oldest keys are evicted when the limit is reached
- **Observability:** Eviction metrics alert on abnormal growth

**Residual risk:** An attacker could cycle through 1,000,000 unique IPs, causing 990,000 evictions. This is CPU-intensive but not memory-exhausting. The eviction rate can be monitored.

### 9.2 Hot-Key Attack

**Attack:** Attacker sends 1,000,000 events with the same `src_ip`.

**Impact:** A single key could accumulate 1,000,000 observations, exhausting memory.

**Mitigation:**
- **Per-key observation limit:** `max_observations=1,000` prevents more than 1,000 observations per key
- **FIFO eviction:** Oldest observations are evicted when the limit is reached
- **Window expiration:** Observations older than `timespan` are automatically removed

**Residual risk:** An attacker could send 1,000,000 events to the same `src_ip`, causing 999,000 evictions. This is CPU-intensive but not memory-exhausting. The eviction rate can be monitored.

### 9.3 Long-Window Attack

**Attack:** Attacker sends events continuously over a long period, preventing window expiration.

**Impact:** State is retained indefinitely, exhausting memory over time.

**Mitigation:**
- **Window duration limit:** Maximum `timespan` of e.g., 1 hour prevents indefinite retention
- **Global key limit:** Even with long windows, only 10,000 keys can be active
- **Periodic cleanup:** A background task can purge expired keys

**Residual risk:** An attacker could maintain 10,000 active keys with long windows, consuming memory. However, the global limit bounds this to a known maximum.

### 9.4 Summary

| Attack Type | Mitigation | Residual Risk |
|-------------|-----------|---------------|
| High-cardinality | Global key limit + LRU eviction | CPU cost of evictions |
| Hot-key | Per-key observation limit + FIFO eviction | CPU cost of evictions |
| Long-window | Window duration limit + global key limit | Bounded memory usage |

**All attacks are mitigated by bounded state.** The system cannot be forced into unbounded memory growth.

---

## 10. Correlation vs Confidence

### 10.1 Existing Confidence Semantics

The codebase distinguishes three types of confidence:
1. **Detector confidence:** Computed by the detector (e.g., beaconing periodicity score)
2. **Contextual confidence:** Computed by `EvidenceFusionEngine` (e.g., threat intel + prevalence)
3. **Alert priority:** Derived from severity, not confidence

### 10.2 Event-Count Correlation Confidence

Event-count correlation should produce a **detector confidence** value, not a new `correlation_score`.

**Proposed confidence calculation:**
```python
# Base confidence from count
count_score = min(1.0, event_count / threshold) * 0.5

# Additional confidence from context
if process_name is present:
    count_score += 0.15
if dst_ip is rare:
    count_score += 0.10

# Clamp to [0.0, 1.0]
confidence = max(0.0, min(1.0, count_score))
```

This is consistent with the existing beaconing confidence calculation:
```python
confidence = analysis["periodicity_score"] * 0.55
count_score = min(analysis["count"] / 30.0, 1.0) * 0.15
# ... discounts ...
confidence = max(0.0, min(1.0, confidence))
```

### 10.3 No New Numeric Concept

**No `correlation_score` is introduced.** The existing `confidence` field on `DetectionResult` is used.

**Justification:**
- `confidence` already has a well-defined semantics: "how confident is the detector that this is anomalous?"
- Event-count correlation is just another detection signal
- Introducing a new score would require changes to `ContextualAssessment`, `EvidenceFusionEngine`, and `Alert` — all of which are unnecessary

### 10.4 Summary

| Concept | Field | Computed By |
|---------|-------|-------------|
| Detector confidence | `DetectionResult.confidence` | EventCountCorrelationDetector |
| Contextual confidence | `ContextualAssessment.final_confidence` | EvidenceFusionEngine |
| Alert severity | `Alert.severity` | DecisionEngine (from assessment or detector) |
| Alert priority | `Alert.priority` | DecisionEngine (derived from severity) |

---

## 11. Rule Language Implications

### 11.1 Current Rule Schema

```yaml
rule_id: port_scan
name: "Port Scan Detection"
description: "Detects port scanning activity from a single source IP"
enabled: true
version: 1

detector: PortScanDetector
parameters:
  min_unique_ports: 10
  min_connection_rate: 1.0

severity: MEDIUM
confidence_threshold: 0.5

tags:
  - reconnaissance
  - scanning
  - network

metadata:
  mitre_attack:
    - T1046: Network Service Scanning
  cwe:
    - CWE-200: Exposure of Sensitive Information to an Unauthorized Actor
```

### 11.2 Proposed Event-Count Rule Schema

```yaml
rule_id: failed_login_brute_force
name: "Failed Login Brute Force Detection"
description: "Detects high rates of failed login attempts"
enabled: true
version: 1

detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    group_by:
      - src_ip
    count: 5
    timespan: 5m
    filter:
      event_type: "authentication_failed"

severity: HIGH
confidence_threshold: 0.6

tags:
  - brute_force
  - authentication

metadata:
  mitre_attack:
    - T1110: Brute Force
```

### 11.3 Validation Location

Rule validation would occur in `RuleLoader.load_rule()`:
```python
if detector == "EventCountCorrelationDetector":
    correlation = parameters.get("correlation", {})
    if not isinstance(correlation, dict):
        raise DetectionError("correlation must be a mapping")
    if correlation.get("type") != "event_count":
        raise DetectionError("only 'event_count' correlation type is supported")
    if "count" not in correlation:
        raise DetectionError("correlation.count is required")
    if "timespan" not in correlation:
        raise DetectionError("correlation.timespan is required")
    # Validate group_by fields
    valid_group_by = {"src_ip", "dst_ip", "hostname", "username"}
    for field in correlation.get("group_by", []):
        if field not in valid_group_by:
            raise DetectionError(f"Invalid group_by field: {field}")
    # Validate timespan format
    if not re.match(r"^\d+[smhd]$", str(correlation.get("timespan", ""))):
        raise DetectionError("timespan must be in format: <number><unit> (s/m/h/d)")
```

### 11.4 Existing Rules Unchanged

Existing rules continue to work unchanged. The new `EventCountCorrelationDetector` is an additional detector type, not a replacement.

### 11.5 Legal group_by Fields

| Field | Source | Notes |
|-------|--------|-------|
| `src_ip` | `NormalizedEvent.src_ip` | Required for host isolation |
| `dst_ip` | `NormalizedEvent.dst_ip` | Optional |
| `hostname` | `NormalizedEvent.hostname` | Optional, fallback for src_ip |
| `username` | `NormalizedEvent.username` | Optional |

**Host isolation requirement:** At least one of `src_ip` or `hostname` must be in `group_by`.

### 11.6 Invalid Timespan Handling

Invalid timespan values (e.g., `"invalid"`, `"5x"`, `"-1m"`) should raise `DetectionError` during rule loading.

### 11.7 Invalid Count Handling

Invalid count values (e.g., `0`, `-1`, `"five"`) should raise `DetectionError` during rule loading.

### 11.8 Correlation Rule Placement

Correlation rules belong in the same `rules/` directory as other detector rules. They are loaded by `RuleLoader` and registered with `DetectionManager` like any other detector.

---

## 12. Replay Implications

### 12.1 Current Replay Pipeline

```python
def _process_replay_event(self, event: NormalizedEvent, ...) -> list[DetectionResult]:
    if self._temporal_engine is not None:
        self._temporal_engine.observe(event)
    
    feature_vector = self._feature_extractor.extract(event)
    if feature_vector is not None:
        detection_results.extend(
            self._detection_manager.process_feature_vector(feature_vector)
        )
    
    if self._beaconing_detector is not None:
        result = self._beaconing_detector.detect(event)
        if result.matched:
            detection_results.append(result)
    
    return detection_results
```

### 12.2 Event-Count Correlation in Replay

The `EventCountCorrelationDetector` would be added to the replay pipeline:

```python
if self._event_count_correlator is not None:
    self._event_count_correlator.observe(event)
    # Check for threshold crossings
    detections = self._event_count_correlator.get_detections(event)
    detection_results.extend(detections)
```

### 12.3 Fresh State Per Replay

Replay must use isolated state:
```python
# In ReplayEngine.__init__():
if event_count_correlator is None:
    event_count_correlator = EventCountCorrelator()
self._event_count_correlator = event_count_correlator
```

This is consistent with how `TemporalEngine` and `EndpointCorrelator` are handled.

### 12.4 Semantic Equivalence

Replay must produce identical `DetectionResult` objects as live processing for the same input:
- Same events → same state → same detections
- Order matters: events must be processed in chronological order
- Timestamps are preserved from the log file

### 12.5 No AlertQueue Involvement

Replay does not involve `AlertQueue`. Detections are returned as a list, and alerts are optionally generated via `DecisionEngine` (if provided).

### 12.6 Bounded Replay State

Replay state is bounded by the same limits as live state:
- `max_keys=10,000`
- `max_observations_per_key=1,000`
- `window_duration` from rule configuration

### 12.7 Architectural Changes Required

**None.** The replay pipeline already supports optional stateful components. The `EventCountCorrelator` would be added as another optional component, similar to `TemporalEngine` and `BeaconingDetector`.

---

## 13. Files/Classes That Would Need Modification

### 13.1 New Files

| File | Purpose |
|------|---------|
| `app/detection/detectors/event_count_correlator.py` | New detector class |
| `app/detection/detectors/__init__.py` | Export new detector |

### 13.2 Modified Files

| File | Change |
|------|--------|
| `app/detection/rule_loader.py` | Add `EventCountCorrelationDetector` to `DETECTORS` dict |
| `app/detection/detectors/__init__.py` | Export `EventCountCorrelationDetector` |
| `app/replay/replay_engine.py` | Add optional `event_count_correlator` parameter |
| `app/core/application.py` | Wire `EventCountCorrelator` into DI container |

### 13.3 Test Files

| File | Purpose |
|------|---------|
| `tests/test_event_count_correlator.py` | Unit tests for the detector |
| `tests/test_replay_event_count.py` | Replay integration tests |

### 13.4 Rule Files

| File | Purpose |
|------|---------|
| `rules/failed_logins.yaml` | Example rule (can be added in Phase 4.9.2) |

---

## 14. Proposed Phase 4.9.2 Implementation Scope

### 14.1 Core Implementation

1. **`EventCountCorrelator` class** (`app/detection/detectors/event_count_correlator.py`)
   - Bounded state management (global key limit, per-key observation limit)
   - LRU eviction, FIFO eviction, window expiration
   - Threshold detection and `DetectionResult` production
   - Thread-safe with `Lock`
   - Metrics tracking

2. **Rule loading support** (`app/detection/rule_loader.py`)
   - Add `EventCountCorrelationDetector` to `DETECTORS` dict
   - Parse `correlation` block from YAML
   - Validate `group_by`, `count`, `timespan`, `filter`

3. **Replay integration** (`app/replay/replay_engine.py`)
   - Add optional `event_count_correlator` parameter
   - Call `correlator.observe(event)` in `_process_replay_event()`
   - Collect detections from correlator

4. **DI wiring** (`app/core/application.py`)
   - Register `EventCountCorrelator` as singleton
   - Inject into `DetectionManager`

### 14.2 Tests

1. **Unit tests** (`tests/test_event_count_correlator.py`)
   - Threshold crossing
   - Window expiration
   - Duplicate event handling
   - LRU eviction
   - FIFO eviction
   - Thread safety

2. **Replay tests** (`tests/test_replay_event_count.py`)
   - Fresh state per replay
   - Semantic equivalence with live processing
   - Bounded state in replay

3. **Rule loading tests** (`tests/test_rule_loader_event_count.py`)
   - Valid rule parsing
   - Invalid rule rejection
   - Missing required fields

### 14.3 Example Rule

```yaml
rule_id: failed_login_brute_force
name: "Failed Login Brute Force Detection"
description: "Detects high rates of failed login attempts"
enabled: true
version: 1

detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    group_by:
      - src_ip
    count: 5
    timespan: 5m
    filter:
      event_type: "authentication_failed"

severity: HIGH
confidence_threshold: 0.6

tags:
  - brute_force
  - authentication

metadata:
  mitre_attack:
    - T1110: Brute Force
```

---

## 15. Explicit Non-Goals

The following are **explicitly out of scope** for Phase 4.9.1 and 4.9.2:

### 15.1 Not Implemented

- **Cardinality correlation:** Counting unique values (e.g., unique destinations)
- **Ordered sequence correlation:** Detecting specific event sequences
- **Cross-detector correlation:** Correlating detections from different detectors
- **Complex temporal expressions:** "A then B then C within X minutes"
- **Persistent state:** State is in-memory only; no disk persistence
- **Distributed correlation:** Single-node only; no cluster support
- **Rule hot-reloading:** Rules are loaded at startup only
- **API/UI for correlation:** No REST API or web UI
- **Alert correlation:** Existing `DecisionEngine` correlation is unchanged
- **Incident correlation:** Existing `EntityCorrelationService` is unchanged

### 15.2 Not Modified

- `DetectionResult`
- `ContextualAssessment`
- `ContextualIntelligenceService`
- `DecisionEngine`
- `Alert`
- `IncidentService`
- `EntityCorrelationService`
- `AlertQueue`
- `ReplayEngine` (only extended, not modified)
- Providers
- Storage
- Configuration schema

---

## Summary

### Key Findings

1. **`DetectionResult` is sufficient** for multi-event correlation. The existing `contributing_event_ids` field, `evidence` list, and `metadata` dict already support the required semantics.

2. **No new `CorrelatedDetection` domain object is necessary.** The existing pipeline contracts (`ContextualIntelligenceService`, `DecisionEngine`, `ReplayEngine`) all accept `DetectionResult` and would work unchanged.

3. **The correct architecture is an event-count detector**, not a post-processing correlation engine. This follows the existing pattern of `BeaconingDetector` and `CorrelationDetector`.

4. **Bounded state is essential** and already exists in the codebase (`TemporalEngine`, `EndpointCorrelator`). The new correlator should follow the same patterns.

5. **Replay compatibility is automatic** because the correlator produces `DetectionResult` objects that flow through the existing pipeline.

### Recommended Next Steps

1. Implement `EventCountCorrelator` as a new detector
2. Add rule loading support for `correlation` blocks
3. Integrate into replay pipeline
4. Write comprehensive tests
5. Add example rules

---

**PHASE 4.9.1 DESIGN COMPLETE — STOP FOR REVIEW**

## Related Documents

- [[Architecture]]
