# PHASE 5.5 ARCHITECTURE GATE — Unified Alert Search Service

**Date**: 2026-09-05  
**Phase**: 5.5 — Unified Alert Search Service  
**Status**: ARCHITECTURE GATE — Pre-Implementation Correctness Review

---

## 1. Phase Objective

Provide a unified, bounded, deterministic search service that merges alerts from two independent sources — the in-memory `AlertQueue` (live operational view) and `AlertPersistence` (durable historical view) — while preserving:

- Correct search-limit semantics (final limit applied **after** filtering and merge)
- Canonical `entity_key` semantics (single source of truth)
- Explicit queue availability semantics (no fictitious states)
- Explicit conflict resolution between queue and persistence copies
- Bounded intermediate collections at every stage

**What this is NOT**: A timeline subsystem, a full event store, a search engine, or a dashboard backend.

---

## 2. Critical Correctness Issue: Search-Limit Semantics

### 2.1 The Problem

The current `AlertPersistence.list_all()` accepts a `limit` parameter:

```python
def list_all(self, limit: int | None = None) -> AlertQueryResult:
    bounded_limit = min(max(1, int(limit) if limit is not None else self._max_alerts), self._max_alerts)
    # ... returns at most `bounded_limit` alerts
```

**This is correct for persistence-only queries** because `max_alerts` is the explicit configured logical bound on the retained set. However, if a future unified search service were to pass the caller's final `limit` directly to `list_all()`, it would **truncate the source before filtering**, violating the correct pipeline:

```
bounded source retrieval
    → apply filters
    → merge/deduplicate
    → resolve conflicts
    → deterministic sort
    → apply final caller limit
```

### 2.2 Correct Semantics

**For persistence retrieval in a unified search context:**

- Retrieve up to `max_alerts` (the configured retention bound) — this is the **complete retained set**, bounded by design.
- Apply filters to the complete retrieved set.
- Merge with queue results.
- Apply deduplication and conflict resolution.
- Sort deterministically.
- Apply the **final caller limit** only at the end.

**For queue retrieval in a unified search context:**

- Retrieve the complete queue snapshot (bounded by `max_size`).
- Apply equivalent filters where practical.
- Merge with persistence results.

### 2.3 Regression Test Requirement

A regression test must prove:

1. Persistent store contains more than the requested search limit.
2. The matching alert is outside the first N persisted rows.
3. Search still finds the matching alert.
4. Final returned result count remains ≤ requested limit.

```python
def test_search_limit_does_not_truncate_persistence_source():
    """Prove that search(limit=10) finds alerts beyond position 10 in persistence."""
    # Setup: persistence has 100 alerts, search limit is 10
    # The target alert is at position 50 in created_at DESC order
    # Expected: search finds the target alert (because we retrieve max_alerts, not limit)
    # Expected: final result count ≤ 10
```

---

## 3. Entity Key Semantics — Resolved

### 3.1 Canonical Source of Truth

The canonical entity-key algorithm is defined in `EntityCorrelationService._compute_entity_key()`:

```python
@staticmethod
def _compute_entity_key(alert: Alert) -> str:
    entity_context = alert.entity_context or {}
    host = entity_context.get("host")
    process_name = entity_context.get("process_name")
    dst_ip = entity_context.get("dst_ip")

    # Priority 1: host + process_name
    if host and process_name:
        return f"{host}:{process_name}"

    # Priority 2: host + dst_ip
    if host and dst_ip:
        return f"{host}:{dst_ip}"

    # Priority 3: host alone
    if host:
        return f"{host}:*"

    # Priority 4: dst_ip alone
    if dst_ip:
        return f"*:{dst_ip}"

    # Priority 5: stable fallback
    return f"unknown:{alert.alert_id}"
```

**Return type**: `str` (never `None`).

### 3.2 Current Inconsistency

`AlertPersistence._compute_entity_key()` duplicates this logic but returns `str | None`:

```python
# In alert_persistence.py (BUG)
def _compute_entity_key(self, alert: Alert) -> str | None:
    # ... same logic ...
    return f"unknown:{alert.alert_id}"  # Always returns str, never None
```

**This is a bug**: the return type annotation says `str | None` but the implementation always returns `str`. The method should either:
1. Be removed and `AlertPersistence` should import and use `EntityCorrelationService._compute_entity_key()` directly, OR
2. Have its return type corrected to `str`.

### 3.3 Required Change for Phase 5.5

**Do not invent a new derivation inside `AlertSearchService`.**

The correct approach is:
- `AlertSearchService` must use `EntityCorrelationService.compute_entity_key(alert)` for all entity-key computations.
- `AlertPersistence._compute_entity_key()` should be deprecated and replaced with a call to the canonical service.
- The same logical alert must produce the same entity key whether it came from queue or persistence.

### 3.4 Verification

```python
# Same alert, same entity key regardless of source
alert = make_alert(host="workstation01", process_name="svchost.exe")
ecs = EntityCorrelationService()

queue_key = ecs.compute_entity_key(alert)  # "workstation01:svchost.exe"
persistence_key = ecs.compute_entity_key(alert)  # "workstation01:svchost.exe"

assert queue_key == persistence_key  # Must hold
```

---

## 4. Queue Availability Semantics — Resolved

### 4.1 Current State

`AlertQueue` has **NO "unavailable" state**. It is either:
- **Operational**: returns data (possibly empty)
- **Full**: raises `AlertQueueFull` on enqueue

There is no mechanism for the queue to become unavailable under the current architecture. The queue is a simple in-memory dict with an RLock.

### 4.2 Implication for AlertSearchService

**Do not create a fictitious availability state for the queue.**

If `AlertQueue` is instantiated, it is available. If it raises `AlertQueueFull`, that is an exceptional condition that should propagate (not be silently converted to an empty result).

### 4.3 Correct Semantics

| Condition | Behavior |
|-----------|----------|
| Queue operational, no alerts | Return `[]` (empty, not unavailable) |
| Queue operational, has alerts | Return filtered/sorted alerts |
| Queue raises `AlertQueueFull` | Propagate exception (do not silently convert) |
| Queue is `None` | Return `[]` (no queue configured) |

**Unexpected queue exceptions must have explicit semantics; do not silently convert them to an empty successful result.**

---

## 5. Conflict Behavior — Explicit

### 5.1 Definition of Conflict

When the same `alert_id` exists in both queue and persistence:

| Condition | Classification | Action |
|-----------|---------------|--------|
| Same `alert_id`, same payload | Not a conflict | Queue copy is authoritative |
| Same `alert_id`, different immutable payload | **Payload conflict** | Return `DEGRADED` with `reason="payload_conflict"` |
| Same `alert_id`, lifecycle-only differences | Not a conflict | Queue copy is authoritative (lifecycle is mutable) |

### 5.2 Rationale

- **Alerts are immutable** (`frozen=True, slots=True`). The original detection evidence must be preserved.
- **Lifecycle state is mutable** (`OPEN` → `ACKNOWLEDGED` → `CLOSED`). Differences in lifecycle state are expected and do not indicate corruption.
- **Queue copy is authoritative** because it represents the current operational state (including any lifecycle transitions).
- **Persistence copy is not separately returned** to avoid duplicate entries.
- **No source is mutated** during conflict resolution.

### 5.3 Test Requirement

```python
def test_payload_conflict_returns_degraded():
    """Same alert_id with different payload → DEGRADED, queue copy returned."""
    # Setup: save alert to persistence, then modify payload and enqueue to queue
    # Expected: AlertSearchService.search() returns DEGRADED with reason="payload_conflict"
    # Expected: Returned alert is the queue copy
    # Expected: Neither source is mutated
```

---

## 6. Merge Pipeline — Corrected Order

### 6.1 Correct Pipeline

```
Queue bounded snapshot (≤ max_size)
       ↓
  source filtering (filter_alerts)
       ↓
Persistence bounded complete snapshot (≤ max_alerts)
       ↓
  source filtering (filter_alerts)
       ↓
       merge/dedup (by alert_id)
       ↓
  conflict handling (payload_conflict → DEGRADED)
       ↓
       canonical sort (sort_alerts)
       ↓
       final limit (caller's limit)
```

### 6.2 Critical Invariants

1. **Do not apply the final caller limit before filtering and merge.**
2. **Do not allow either source's retrieval limit to become an accidental search-result truncation.**
3. **Filtering is applied to each source independently before merge.**
4. **Deduplication is by `alert_id` (not by fingerprint).**
5. **Conflict resolution happens after merge, before sort.**
6. **Final limit is applied after sort.**

### 6.3 Pseudocode

```python
def search(self, *, limit: int, **filters) -> AlertSearchResult:
    # 1. Queue snapshot (bounded by max_size)
    queue_alerts = self._queue.list(sort=False) if self._queue else []
    
    # 2. Apply filters to queue
    queue_filtered = filter_alerts(queue_alerts, **filters)
    
    # 3. Persistence snapshot (bounded by max_alerts, NOT by limit)
    persistence_result = self._persistence.list_all(limit=None)  # Get complete set
    persistence_alerts = persistence_result.alerts
    
    # 4. Apply filters to persistence
    persistence_filtered = filter_alerts(list(persistence_alerts), **filters)
    
    # 5. Merge by alert_id
    merged = {}
    for alert in queue_filtered:
        merged[alert.alert_id] = alert
    for alert in persistence_filtered:
        if alert.alert_id not in merged:
            merged[alert.alert_id] = alert
    
    # 6. Conflict resolution
    conflicts = []
    for alert_id, alert in merged.items():
        queue_alert = next((a for a in queue_filtered if a.alert_id == alert_id), None)
        persistence_alert = next((a for a in persistence_filtered if a.alert_id == alert_id), None)
        if queue_alert and persistence_alert:
            if queue_alert.to_dict() != persistence_alert.to_dict():
                conflicts.append(alert_id)
    
    if conflicts:
        return AlertSearchResult(
            alerts=tuple(merged.values()),
            status=AlertSearchStatus.DEGRADED,
            reason="payload_conflict",
        )
    
    # 7. Canonical sort
    sorted_alerts = sort_alerts(merged.values())
    
    # 8. Apply final limit
    final_alerts = sorted_alerts[:limit]
    
    return AlertSearchResult(
        alerts=tuple(final_alerts),
        status=AlertSearchStatus.AVAILABLE,
    )
```

---

## 7. Boundedness Proof

### 7.1 Intermediate Collection Bounds

| Stage | Collection | Bound | Justification |
|-------|-----------|-------|---------------|
| Queue snapshot | `queue_alerts` | ≤ `max_size` (default 10,000) | Queue is bounded by design |
| Queue filtered | `queue_filtered` | ≤ `max_size` | Filtering can only reduce |
| Persistence snapshot | `persistence_alerts` | ≤ `max_alerts` (default 10,000) | Persistence is bounded by design |
| Persistence filtered | `persistence_filtered` | ≤ `max_alerts` | Filtering can only reduce |
| Merged | `merged.values()` | ≤ `max_size + max_alerts` (default 20,000) | Union of two bounded sets |
| Sorted | `sorted_alerts` | ≤ `max_size + max_alerts` | Sort preserves cardinality |
| Final | `final_alerts` | ≤ `limit` | Final limit applied |

### 7.2 Memory Bound Claim

**Logical bound only**: The merged intermediate set is bounded by `max_size + max_alerts` (default 20,000 alerts). This is a **logical bound**, not a physical memory guarantee. Physical memory usage depends on alert payload size.

**Do not claim** physical-memory or performance guarantees beyond this logical bound.

### 7.3 Persistence Retrieval Bound

**Critical**: `list_all()` must retrieve up to `max_alerts`, NOT up to the caller's `limit`. This ensures the complete retained set is available for filtering and merge.

```python
# CORRECT: Retrieve complete retained set
persistence_result = self._persistence.list_all(limit=None)

# INCORRECT: Would truncate source before filtering
persistence_result = self._persistence.list_all(limit=caller_limit)
```

---

## 8. Component List

### 8.1 New Components (1)

| Component | Purpose | Pattern |
|-----------|---------|---------|
| `AlertSearchService` | Unified search across queue + persistence | Follows `InvestigationContextService` pattern |

### 8.2 Modified Components (2)

| Component | Change | Reason |
|-----------|--------|-------|
| `AlertPersistence` | Fix `_compute_entity_key()` return type; add `list_all()` with correct semantics | Correctness |
| `AlertManager` | Add `search_alerts()` method that delegates to `AlertSearchService` | Unified search API |

### 8.3 Configuration Components (0)

No new configuration required. `AlertSearchService` uses existing `AlertQueue` and `AlertPersistence` configurations.

### 8.4 Total New Files

- `app/services/alert_search_service.py` — the search service implementation
- `tests/test_phase55_alert_search.py` — comprehensive tests

**Total new files**: 2  
**Total modified files**: 2

---

## 9. API Design

### 9.1 AlertSearchService

```python
class AlertSearchService:
    """Unified search service across AlertQueue and AlertPersistence.
    
    Thread-safe. Search operations are read-only.
    """
    
    def __init__(
        self,
        alert_queue: AlertQueue | None,
        alert_persistence: AlertPersistence | None,
        entity_correlation_service: EntityCorrelationService,
    ) -> None: ...
    
    def search(
        self,
        *,
        limit: int = 100,
        min_priority: AlertPriority | None = None,
        min_severity: Severity | None = None,
        rule_id: str | None = None,
        host: str | None = None,
        lifecycle_state: AlertLifecycleState | None = None,
        entity_key: str | None = None,
    ) -> AlertSearchResult: ...
    
    def get_status(self) -> AlertSearchStatus: ...
```

### 9.2 AlertSearchResult

```python
@dataclass(frozen=True, slots=True)
class AlertSearchResult:
    """Result of an alert search operation.
    
    Attributes:
        alerts: Tuple of merged, filtered, sorted Alert objects.
        status: Current search status.
        reason: Optional explanation for DEGRADED status.
    """
    alerts: tuple[Alert, ...]
    status: AlertSearchStatus
    reason: str | None = None
```

### 9.3 AlertSearchStatus

```python
class AlertSearchStatus(str, Enum):
    """Status of an alert search operation.
    
    Semantics:
        AVAILABLE: Search completed successfully; results may be empty.
        DEGRADED: Search completed but detected payload conflicts between
                  queue and persistence copies.
    """
    AVAILABLE = "AVAILABLE"
    DEGRADED = "DEGRADED"
```

### 9.4 AlertManager Integration

```python
class AlertManager:
    def __init__(self, ..., alert_search_service: AlertSearchService | None = None): ...
    
    def search_alerts(self, *, limit: int = 100, **filters) -> list[Alert]:
        """Unified search across queue and persistence."""
        if self._alert_search_service is None:
            return self.list_alerts(limit=limit, **filters)
        result = self._alert_search_service.search(limit=limit, **filters)
        return list(result.alerts)
```

---

## 10. Test Matrix

### 10.1 Search-Limit Correctness Tests

| Test Name | Description | Expected |
|-----------|-------------|----------|
| `test_search_limit_does_not_truncate_persistence` | Persistence has 100 alerts, search limit is 10, target is at position 50 | Target is found |
| `test_search_limit_applied_after_merge` | Queue has 5 alerts, persistence has 50, limit is 10 | Result has ≤ 10 alerts |
| `test_search_limit_zero_returns_one` | limit=0 should return at least 1 (bounded minimum) | Result has ≥ 1 alert |
| `test_search_limit_negative_returns_one` | limit=-1 should return at least 1 | Result has ≥ 1 alert |

### 10.2 Entity Key Semantics Tests

| Test Name | Description | Expected |
|-----------|-------------|----------|
| `test_entity_key_canonical_across_sources` | Same alert, queue vs persistence entity key | Keys match |
| `test_entity_key_precedence` | All 5 precedence levels | Correct key format |
| `test_entity_key_fallback` | Alert with no entity context | `unknown:<alert_id>` |

### 10.3 Queue Availability Tests

| Test Name | Description | Expected |
|-----------|-------------|----------|
| `test_queue_unavailable_not_fictitious` | Queue is always available if instantiated | No UNAVAILABLE status |
| `test_queue_full_propagates` | Queue raises AlertQueueFull | Exception propagates |
| `test_queue_none_returns_empty` | No queue configured | Empty result, AVAILABLE |

### 10.4 Conflict Resolution Tests

| Test Name | Description | Expected |
|-----------|-------------|----------|
| `test_payload_conflict_returns_degraded` | Same alert_id, different payload | DEGRADED, queue copy returned |
| `test_lifecycle_difference_not_conflict` | Same alert_id, different lifecycle state | AVAILABLE, queue copy returned |
| `test_conflict_does_not_mutate_sources` | Conflict resolution | Neither source mutated |

### 10.5 Merge Pipeline Tests

| Test Name | Description | Expected |
|-----------|-------------|----------|
| `test_merge_deduplicates_by_alert_id` | Same alert in both sources | Single result |
| `test_merge_preserves_unique_queue_alerts` | Alert only in queue | Included in result |
| `test_merge_preserves_unique_persistence_alerts` | Alert only in persistence | Included in result |
| `test_filter_applied_before_merge` | Filter reduces both sources | Correct filtered merge |
| `test_sort_applied_after_merge` | Sort order is deterministic | Correct sort order |
| `test_limit_applied_after_sort` | Limit truncates sorted results | Correct truncation |

### 10.6 Boundedness Tests

| Test Name | Description | Expected |
|-----------|-------------|----------|
| `test_queue_bounded_by_max_size` | Queue has max_size alerts | No more than max_size |
| `test_persistence_bounded_by_max_alerts` | Persistence has max_alerts alerts | No more than max_alerts |
| `test_merged_bounded_by_sum` | Both sources at capacity | ≤ max_size + max_alerts |

### 10.7 Focused Test Count

- Phase 5.5 tests: **~50 focused tests**
- Full suite target: **~1900 total tests**

---

## 11. Implementation Order

1. **Fix `AlertPersistence._compute_entity_key()` return type** (bug fix)
2. **Implement `AlertSearchService`** with correct pipeline
3. **Add `AlertManager.search_alerts()`** method
4. **Write comprehensive tests**
5. **Run full test suite**
6. **Update CURRENT_STATE.md**

---

## 12. Out of Scope

- Timeline queries (deferred to Phase 5.6+)
- Count queries (deferred to Phase 5.6+)
- Repository abstraction (not needed for single store)
- Advanced search (full-text, regex, etc.)

---

## 13. Acceptance Criteria

- [ ] Search-limit correctness: `limit` is final result-set limit, not source retrieval limit
- [ ] Entity key: single canonical source (`EntityCorrelationService`), no duplication
- [ ] Queue availability: no fictitious states, exceptions propagate
- [ ] Conflict behavior: explicit, tested, documented
- [ ] Merge pipeline: correct order (filter → merge → conflict → sort → limit)
- [ ] Boundedness: every intermediate collection is bounded
- [ ] Tests: all focused tests pass, full suite passes
- [ ] No production code modified until architecture gate is approved

---

## 14. Validation Commands

Before declaring the architecture gate complete:

```bash
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/pytest -q
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

---

**Report generated**: 2026-09-05  
**Status**: ARCHITECTURE GATE — Awaiting Implementation Approval

## Related Documents

- [[CURRENT_STATE]]
- [[Architecture]]
