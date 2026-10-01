# Phase 5.1.4 — Baseline Architecture Semantic Hardening

## Classification Timing

Baseline classification occurs **before** recording the current event. The process is as follows:

1. Read existing profile/baseline state.
2. Classify the current event against that state.
3. Record the observation.
4. Return classification plus resulting profile state.

## Baseline Classifications

The following explicit states replace ambiguous use of "normal":

- `BASELINE_UNAVAILABLE`: Baseline data is not available.
- `BASELINE_WARMING`: Baseline is in the process of being established.
- `BASELINE_NEW_VALUE`: The observed value is new and not yet established.
- `BASELINE_RARE_VALUE`: The observed value is rare based on historical data.
- `BASELINE_ESTABLISHED`: The observed value is mature and established.

### Mathematical Conditions

- `BASELINE_ESTABLISHED` requires:
  - Mature profile
  - Known value
  - Historical count strictly greater than `rare_threshold`
- Rare classification uses the value count **before** the current observation is recorded.

## Stale Profile Semantics

- Do NOT automatically transition `STALE → MATURE` from a single new event.
- Choose `STALE → WARMING → MATURE`, requiring the normal maturity criteria again.

## Poisoning Controls

- Remove "freeze/lock during high-alert periods" from this phase unless repository evidence shows an existing safe mechanism.
- Do not introduce coupling between behavioral baselines and alert lifecycle.
- Per-entity update rate limiting is not required for the first baseline implementation.

## State/Resource Bounds

- Distinguish:
  - cumulative `observation_count`
  - stored distinct values
  - retained individual observations
- Use saturating counters if appropriate.
- Preserve existing bounds on profiles, distinct values, and value length.

## Future Timestamp Policy

**Selected Policy: CLAMP (normalize to processing clock)**

When an event's timestamp exceeds the processing clock by more than `future_skew_threshold`, the timestamp is **clamped** to `processing_time + future_skew_threshold`. This single deterministic rule applies uniformly.

### Effect on Live Processing

- The clamped timestamp is used for all baseline computations (maturity age, first_seen, last_seen).
- The clamped timestamp is stored in the observation record.
- Processing never blocks waiting for "future" events.
- Clamping is deterministic: the same input produces the same output for a fixed event timestamp, fixed processing-time context, and fixed skew configuration.

### Effect on Replay

- Replay uses event-provided timestamps as-is (no clamping during replay), because:
  - Replay events carry embedded provenance markers indicating their source (live vs replay file).
  - A replay run with identical event ordering produces identical classification results.
- The clamped value during live is deterministic and reproducible if replay injects the same events with the same original timestamps.

### Effect on Out-of-Order Events

- Out-of-order events are processed in arrival order; their original timestamps are preserved (no clamping unless the timestamp itself is beyond the skew threshold).
- Maturity calculation uses the event's original timestamp for age determination.
- Clamping only applies when the event's timestamp is strictly beyond the future-skew threshold from the **processing clock** at ingestion time; it does not retroactively change already-stored observations.

### Effect on Maturity Calculation

- Maturity age is measured from `min(first_seen_timestamp, profile_created_timestamp)` using the **clamped** timestamp.
- Clamping cannot artificially accelerate maturity: the clamped value caps future drift without subtracting elapsed time.

### Effect on first_seen

- `first_seen` records the earliest clamped timestamp observed for this entity-field combination.
- Clamping only affects `first_seen` if the first event's timestamp was clamped; subsequent events use their clamped timestamps, and the minimum is taken.

### Effect on last_seen

- `last_seen` records the most recent clamped timestamp.
- Clamping ensures `last_seen` never exceeds the processing clock + skew threshold.

## Summary/Assessment Separation

### `EntityBehaviorSummary` — Descriptive Only

`EntityBehaviorSummary` remains a **descriptive** readout of observed state. It is not a baseline-classification object. It does not:

- carry a baseline classification label,
- carry a risk or anomaly score,
- drive alert generation,
- or otherwise influence detection decisions.

### BaselineClassificationResult — Immutable Query Contract

If callers need the result of a baseline classification query, the **smallest immutable contract** is:

```python
@dataclass(frozen=True)
class BaselineClassificationResult:
    entity_id: EntityId
    field: str
    value: str
    classification: BaselineClassification  # enum below
    profile_maturity: MaturityState        # WARMING | MATURE | STALE
    observation_count: int                  # cumulative after this event
    first_seen: datetime
    last_seen: datetime
```

`BaselineClassificationResult` is:
- **immutable** after construction,
- **read-only** — produced by the baseline service, not stored as profile state,
- **no-op on summary** — the summary does not embed this object,
- **no risk or anomaly score** — classification is the sole derived signal.

The five classification states are:

| State | Meaning |
|---|---|
| `BASELINE_UNAVAILABLE` | No profile exists for this entity-field. |
| `BASELINE_WARMING` | Profile exists but is not yet mature. |
| `BASELINE_NEW_VALUE` | Value has never been seen in this profile. |
| `BASELINE_RARE_VALUE` | Value exists but historical count ≤ `rare_threshold`. |
| `BASELINE_ESTABLISHED` | Value exists and historical count > `rare_threshold` **and** profile is MATURE. |

**Classification never implies threat.** It is a behavioral characterization only.

## Replay Parity

Replay processes events in **file order**, which is the authoritative ordering. For each event in the replay input, the same classification algorithm is applied with the same rules:

| Scenario | Live Behavior | Replay Behavior |
|---|---|---|
| New value | Classified `BASELINE_NEW_VALUE`; value added to profile | Identical — same value, same profile state → same classification |
| Rare value | Classified `BASELINE_RARE_VALUE` using count **before** recording | Identical — count tracked identically; replay rebuilds profile state |
| Established value | Classified `BASELINE_ESTABLISHED`; count incremented | Identical — deterministic state rebuild from ordered events |
| Warming profile | `BASELINE_WARMING` regardless of value novelty | Identical — maturity state tracked identically |
| Stale profile | `BASELINE_WARMING` on next event; does not skip to MATURE | Identical — staleness flag set; first event after stale triggers WARMING |
| Out-of-order event | Processed in arrival order; original timestamp preserved (no clamping unless beyond skew threshold) | Events are replayed in file order, which is the authoritative ordering; no out-of-order within a single replay run |
| Future-timestamp event (live) | Clamped to `processing_time + future_skew_threshold` | No clamping applied; event's original timestamp is used |

**Determinism guarantee**: For any identical ordered event stream (same entity, same field, same timestamps, same order), live and replay produce identical `BaselineClassificationResult` values. Replay does not depend on the live system clock; it uses the replay context clock or the event's embedded timestamp.

## Phase 5.1.5 Implementation Boundary

Phase 5.1.5 **MAY** implement the following, and only the following:

### Models/Classes — MAY Add

| Model | Permitted Operations |
|---|---|
| `BaselineClassification` enum | The five states defined above; no additional variants |
| `BaselineClassificationResult` | Immutable dataclass as defined above |
| `EntityProfile` new fields | `maturity_state: MaturityState` (WARMING/MATURE/STALE), `first_seen: datetime`, `last_seen: datetime`, `observation_count: int`, `distinct_value_count: int`, `value_history: dict[str, int]` (count per value, bounded) |
| `BaselineConfig` | `maturity_window_seconds`, `rare_threshold: int`, `future_skew_threshold_seconds`, `max_distinct_values: int`, `max_observations_retained: int`, `stale_after_seconds: int` |
| `BaselineService` | See public API below |

### Models/Classes — MAY NOT Add

- No alert models, rule models, correlation models, incident models, or fingerprint models.
- No risk scores, anomaly scores, confidence scores, severity, or priority fields on baseline models.

### Public Service API — MAY Add

```python
class BaselineService:
    def classify(self, entity_id: EntityId, field: str, value: str, timestamp: datetime) -> BaselineClassificationResult:
        """
        Classifies the given value against the entity's current baseline.
        Classification is computed BEFORE the observation is recorded.
        Returns BaselineClassificationResult (immutable).
        Raises BaselineUnavailableError if no profile can be built.
        """

    def record(self, entity_id: EntityId, field: str, value: str, timestamp: datetime) -> None:
        """
        Records the observation AFTER classification.
        Updates profile state: increments count, updates distinct values, updates timestamps.
        """

    def get_profile(self, entity_id: EntityId) -> EntityProfile | None:
        """Returns the current profile, or None if no profile exists."""

    def get_classification(self, entity_id: EntityId, field: str, value: str) -> BaselineClassification | None:
        """Returns the current classification for a specific field-value pair, without classifying a new event."""
```

### Configuration Keys — MAY Add

Under a `baseline:` section in the config YAML:

```yaml
baseline:
  maturity_window_seconds: 3600       # minimum wall-clock age before MATURE
  rare_threshold: 5                    # historical count > this → ESTABLISHED
  future_skew_threshold_seconds: 60   # clamp timestamps beyond this
  max_distinct_values: 1000           # per entity-field; excess evicted LRU-style
  max_observations_retained: 10000    # per entity-field; excess discarded
  stale_after_seconds: 86400          # no event for this duration → STALE
```

### State That May Be Stored (In-Memory Profile Store)

- Per-entity `EntityProfile`:
  - `entity_id: EntityId`
  - `created_at: datetime`
  - `maturity_state: MaturityState`
  - `first_seen: datetime`
  - `last_seen: datetime`
  - `observation_count: int` (saturating)
  - `distinct_values: OrderedDict[str, int]` (value → count, bounded)
  - `distinct_value_count: int`

### State That May NOT Be Stored

- No alert state, rule state, incident state, correlation state, fingerprint state.
- No ML models, embeddings, or learned parameters.
- No analyst feedback, tuning data, or suppression lists.

### Maturity Calculation — Exact Rules

A profile is **MATURE** when:
1. `last_seen - first_seen >= maturity_window_seconds` **AND**
2. `observation_count >= maturity_min_observations` (default: 10)

A profile is **STALE** when:
- `current_time - last_seen > stale_after_seconds`

Stale → next event → **WARMING**, then must re-satisfy both MATURE conditions.

### Baseline Status Query Semantics

`get_classification(entity_id, field, value)`:
- Returns `BASELINE_UNAVAILABLE` if no profile exists for entity.
- Returns `BASELINE_WARMING` if profile exists but is not MATURE.
- Returns the computed classification (NEW/RARE/ESTABLISHED) if profile is MATURE.

### Classification API Semantics

`classify(entity_id, field, value, timestamp)`:
1. Fetch or create profile for `entity_id`.
2. If profile is STALE, transition to WARMING.
3. Apply future-timestamp clamping if live.
4. Look up `value` in `profile.distinct_values`.
5. Compute `BaselineClassification`:
   - No profile → `BASELINE_UNAVAILABLE`
   - Profile WARMING → `BASELINE_WARMING`
   - Value unknown → `BASELINE_NEW_VALUE`
   - Value known, count ≤ `rare_threshold` → `BASELINE_RARE_VALUE`
   - Value known, count > `rare_threshold`, profile MATURE → `BASELINE_ESTABLISHED`
6. Return `BaselineClassificationResult` (immutable).
7. Caller then calls `record()` to persist the observation.

### Focused Tests Required

| Test | Description |
|---|---|
| `test_classification_before_recording` | Verify classify() result reflects pre-observation state; record() does not retroactively change it. |
| `test_new_value_classification` | Unknown value with MATURE profile → `BASELINE_NEW_VALUE`. |
| `test_rare_value_classification` | Known value with count ≤ rare_threshold → `BASELINE_RARE_VALUE`. |
| `test_established_value_classification` | Known value with count > rare_threshold + MATURE profile → `BASELINE_ESTABLISHED`. |
| `test_warming_profile_blocks_established` | Profile WARMING → never returns ESTABLISHED regardless of value count. |
| `test_stale_profile_transitions_to_warming` | After stale period, first event transitions to WARMING; does not skip to MATURE. |
| `test_maturity_requires_both_conditions` | Profile must satisfy both time window AND observation count. |
| `test_future_timestamp_clamping` | Event with timestamp > processing_time + skew → clamped; stored and used for maturity. |
| `test_replay_parity_new_value` | Replay same ordered stream as live → same classification for new value. |
| `test_replay_parity_rare_value` | Replay same ordered stream as live → same classification for rare value. |
| `test_replay_parity_established_value` | Replay same ordered stream as live → same classification for established value. |
| `test_replay_parity_stale_to_warming` | Replay same ordered stream as live → same stale-to-warming transition. |
| `test_result_immutability` | `BaselineClassificationResult` is frozen; no fields modified after construction. |
| `test_distinct_value_bounds` | Distinct value count respects `max_distinct_values`; eviction policy is LRU. |
| `test_observation_count_saturates` | `observation_count` stops incrementing at implementation maximum. |
| `test_summary_not_classification` | `EntityBehaviorSummary` does not contain a `BaselineClassification` field. |

### Phase 5.1.5 Does NOT Implement

Phase 5.1.5 explicitly does **NOT** implement:

- Baseline-driven alert generation
- Anomaly scoring
- Risk scoring
- Machine learning of any kind
- Severity changes
- Priority changes
- Confidence changes
- Fingerprint changes
- Deduplication changes
- Incident changes
- Lifecycle changes
- Persistence (profile store is in-memory only for this phase)
- Analyst feedback or tuning
- Suppression or tuning
- Generic correlation
- Graphify integration
- Any modification to existing production code, Alert, DecisionEngine, or detectors
- Any addition of baseline fields to existing models unless listed in the MAY Add table above

## No Implementation

This checkpoint is an **architecture specification only**. No production code, test code, or configuration changes are authorized in this phase.

Do NOT:

- modify existing production code;
- add baseline fields to existing models beyond those in the 5.1.5 boundary table;
- add detectors;
- modify DecisionEngine;
- modify Alert;
- modify severity/priority/confidence;
- add ML;
- add anomaly scoring;
- add persistence;
- add analyst feedback;
- add suppression;
- add correlation;
- integrate Graphify.

## Deferred / Future Capabilities

The following are explicitly **out of scope** for Phase 5.1.5 and remain deferred:

| Capability | Deferred To |
|---|---|
| Baseline-driven alert generation | Phase 5.2+ |
| Anomaly scoring | Phase 5.2+ |
| Risk scoring | Phase 5.3+ |
| Profile persistence (disk/database) | Phase 5.2+ |
| Analyst feedback / tuning | Phase 5.3+ |
| Per-entity update rate limiting | Phase 5.4+ |
| Poisoning controls (freeze/lock) | Phase 5.5+ (requires safe mechanism design) |
| Graphify integration | Future phase |
| Generic correlation with baseline | Phase 6+ |

---

PHASE 5.1.4 BASELINE ARCHITECTURE FINALIZED — READY FOR IMPLEMENTATION

## Related Documents

- [[Architecture]]
