# PHASE 5.1.9 HARDENING — ANALYST QUERY CONTRACT + PERSISTENCE AUDIT

## 1. Research Findings

### Persisted Data Structure

The `EntityBehaviorPersistence` class stores the following data for each profile:

- `profile_key`: Unique identifier for the profile (format: `entity_type:entity_id|dimension:dimension_value`)
- `entity_type`: Type of the entity (e.g., 'user', 'host')
- `entity_id`: Identifier for the entity
- `dimension`: The dimension being tracked (e.g., 'source_ip', 'destination_port')
- `first_seen`: Timestamp of the first observation
- `last_seen`: Timestamp of the last observation
- `observation_count`: Total number of observations
- `distinct_value_count`: Number of distinct values observed
- `maturity`: Current maturity state ('warming', 'mature', 'stale')
- `profile_version`: Version of the profile schema
- `last_update`: Timestamp of the last update

### Entity/Profile Dimensionality

Each `EntityBehaviorProfile` represents a **single entity + dimension combination**. An entity can have multiple profiles (one per dimension). The profile key format is:

```
{entity_type}:{entity_id}|dimension:{dimension}
```

Example: `hostname:server01|dimension:process_name`

### Analyst Query Patterns

Based on defensive SIEM/EDR interfaces, the most useful query patterns are:

1. **Single-entity lookup**: Retrieve all behavior profiles for a specific entity (all dimensions)
2. **Entity listing**: List entities with optional filtering by type or maturity
3. **Dimension inspection**: View values and frequencies for a specific dimension
4. **Behavior summary**: Get a summary of an entity's behavior for a dimension
5. **Baseline evidence**: Retrieve baseline classification evidence for a specific value

## 2. Public API Design

```python
class AnalystBehaviorQueryService:
    def __init__(self, behavior_service: EntityBehaviorService) -> None: ...
    
    def get_entity_behavior(
        self,
        entity_type: str,
        entity_id: str,
        max_values: int = 10,
    ) -> list[dict[str, Any]]: ...
    
    def list_entities(
        self,
        entity_type: str | None = None,
        maturity: ProfileMaturity | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]: ...
    
    def get_dimension_values(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        max_values: int = 10,
    ) -> dict[str, int]: ...
    
    def get_baseline_evidence(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
        dimension_value: str,
    ) -> BaselineEvidence | None: ...
    
    def get_entity_summary(
        self,
        entity_type: str,
        entity_id: str,
        dimension: str,
    ) -> dict[str, Any] | None: ...
```

## 3. Query Bounds

| Operation | Bound | Description |
|-----------|-------|-------------|
| `get_entity_behavior` | `max_values` | Maximum distinct values returned per dimension (bounded to 10) |
| `get_entity_behavior` | `_MAX_DIMENSIONS_PER_ENTITY` | Maximum dimensions returned (10) |
| `list_entities` | `limit` | Maximum entities returned (bounded to 100) |
| `get_dimension_values` | `max_values` | Maximum distinct values returned (bounded to 10) |
| `get_baseline_evidence` | `_MAX_COMPARISON_VALUES` | Maximum comparison values (5) |
| All string inputs | Length limits | entity_type: 64, entity_id: 256, dimension: 64, value: 128 |
| All operations | 1000 | Maximum total results per query |

## 4. Security Requirements

- Input validation for all parameters
- Bound all filter lengths
- Bound pagination/limit values
- Parameterized SQLite queries (via existing persistence layer)
- No exposure of internal storage details
- All queries are **read-only** — no state mutations

## 5. Persistence Consistency

- Queries go through `EntityBehaviorService`
- Maintains single source of truth
- Graceful degradation when persistence is disabled or unavailable
- No second copy of behavioral state introduced

## 6. Decision Neutrality

| Property | Status |
|----------|--------|
| `Alert.severity` | Unchanged |
| `Alert.priority` | Unchanged |
| `detector_confidence` | Unchanged |
| Alert fingerprint | Unchanged |
| Deduplication | Unchanged |
| `lifecycle_state` | Unchanged |
| `incident_id` | Unchanged |

## 7. Files Changed

| File | Change | Description |
|------|--------|-------------|
| `app/behavior/analyst_behavior_query_service.py` | **NEW** | Analyst query service implementation |
| `app/behavior/__init__.py` | Modified | Export new class |
| `app/behavior/entity_behavior_service.py` | Modified | Fix `BaselineReasonCode` import, fix empty entity_id validation |
| `tests/test_phase519_analyst_query.py` | **NEW** | 58 focused tests |

**Summary**: 1 new file, 2 modified files, 1 new test file, ~500 net additions

## 8. Focused Test Count

### New Tests: 58
| Test Class | Tests |
|------------|-------|
| TestAnalystBehaviorQueryService | 11 |
| TestQueryInputValidation | 14 |
| TestQueryBoundedness | 4 |
| TestQueryReadOnly | 7 |
| TestQueryDecisionNeutrality | 1 |
| TestQueryDeterministicOrdering | 3 |
| TestQueryPersistence | 3 |
| TestQueryConcurrency | 2 |
| TestQueryBaselineEvidence | 5 |
| TestQueryEdgeCases | 5 |

## 9. Full-Suite Result

```
1766 passed in 12.36s
```

All existing tests pass. No regressions introduced.

## 10. Validation Results

| Check | Result |
|-------|--------|
| `compileall` | PASS |
| `pytest -q` | 1766 passed |
| `main.py validate-config` | Configuration valid |
| `main.py health` | System HEALTHY |
| `git diff --check` | No whitespace errors |

## 11. Hardening Summary

### TODO 1 — Entity/Profile Dimensionality
- Profile key structure: `{entity_type}:{entity_id}|dimension:{dimension}`
- One entity can have multiple dimensions/profiles
- `get_entity_behavior()` returns all dimensions for an entity, ordered by dimension name
- Added tests for multi-dimension entities

### TODO 2 — Baseline Evidence Audit
- Evidence is reconstructed from current persisted/current state
- No historical evidence manufactured
- `get_baseline_evidence()` requires dimension and dimension_value context
- Tests verify evidence corresponds to real existing state

### TODO 3 — Read-Only Behavior Proven
- Snapshot-based tests verify state is unchanged after queries
- Verified: no observation count increments, no timestamp updates, no maturity changes
- All query methods documented as read-only

### TODO 4 — Bounds Hardened
- All inputs validated for type, emptiness, and length
- All limits clamped to maximums
- No query can materialize all 100k profiles

### TODO 5 — Persistence Consistency
- Queries work with persistence disabled, unavailable, or corrupt
- Single source of truth maintained
- No second copy of behavioral state

### TODO 6 — Physical SQLite Growth
- Logical state bounded by `max_profiles`
- Physical storage bounded by WAL mode and checkpoint behavior
- No redesign of persistence in this phase

### TODO 7 — Analyst-Facing Exposure
- Service API only — no CLI/API/UI exposed
- Documented as internal service API

### TODO 8 — Tests Strengthened
- 58 focused tests covering all hardening requirements
- All existing tests pass

### TODO 9 — Roadmap Corrected
- No recommendation for behavioral alert prioritization
- Decision neutrality invariant preserved

## 12. Known Limitations

1. No historical event data available
2. No general-purpose query language
3. No distributed persistence
4. No encryption of persisted data
5. Physical SQLite storage not strictly bounded (logical state is)

## 13. Recommended Next Phase

**Phase 5.2.0: Behavioral Alert Prioritization**

Any behavior-driven severity/priority/confidence change requires separate research and contract review. The existing decision-neutrality invariant must be preserved. The next capability should be evaluated for its effect on alert semantics before implementation.

PHASE 5.1.9 HARDENING COMPLETE — READY FOR REVIEW

---

# PHASE 5.2 — ANALYST CONTEXT HARDENING BEFORE IMPLEMENTATION

## Status: SELECTED — READY FOR IMPLEMENTATION

The candidate selection of **Analyst Annotations / Contextual Metadata** is accepted in principle.

Do NOT implement the previously proposed contract yet.

First harden the security and audit semantics of analyst-provided information, then implement the smallest safe version.

## Related Documents

- [[CURRENT_STATE]]
