# PHASE 5.4 ARCHITECTURE GATE

**Date**: 2026-09-05  
**Phase**: 5.4 — Persistent Alert Storage Foundation  
**Status**: ARCHITECTURE GATE — Awaiting Implementation Approval

---

## 1. Exact Phase Objective

**Phase 5.4 Objective**: Preserve bounded alert history across process restarts so existing analyst/investigation capabilities can access historical alert evidence.

**What this is NOT**: A timeline subsystem, a full event store, a search engine, or a dashboard backend.

**Primary goal**: When the process restarts, previously-generated alerts are recoverable from persistent storage. The `InvestigationContextService` (Phase 5.3) and `AlertQueue` (Phase 4.7.6) gain a durable historical layer without any change to detection, correlation, or decision logic.

**Success criterion**: After a restart, `AlertPersistence.list_recent()` returns the same alerts that were generated before the restart (subject to bounded retention), and `InvestigationContextService` can query them via a new persistence-backed source.

---

## 2. Minimum API

### 2.1 Method-by-Method Justification

| Method | Current Caller | Concrete Use Case | Why Required Now | Existing API That Could Satisfy It |
|--------|---------------|-------------------|------------------|-----------------------------------|
| `save_alert(alert: Alert) -> bool` | `AlertManager.send_alert()` (post-decision) | Persist every alert that passes deduplication | **Core requirement** — without this, no persistence exists | None. `AlertQueue.enqueue()` is in-memory only. |
| `load_alert(alert_id: UUID) -> Alert \| None` | `InvestigationContextService` (future) | Recover a single alert by ID for investigation context | Required for `get_investigation_context()` to include historical alerts | `AlertQueue.get()` — but only for in-memory alerts |
| `list_recent(limit: int = 100) -> list[Alert]` | `InvestigationContextService` (future) | Return most-recent alerts for entity-level investigation | Required for historical alert evidence in investigation context | `AlertQueue.list()` — but only for in-memory alerts |
| `list_by_entity(entity_key: str, limit: int = 50) -> list[Alert]` | `InvestigationContextService` (future) | Return alerts for a specific entity (host) | Required for entity-centric investigation context | `AlertQueue.list_by_entity()` — but only for in-memory alerts |
| `list_by_incident(incident_id: UUID, limit: int = 100) -> list[Alert]` | `InvestigationContextService` (future) | Return alerts for a specific incident | Required for incident-level investigation context | `AlertQueue.list_by_incident()` — but only for in-memory alerts |
| `get_timeline(...)` | — | **DEFERRED** | No current consumer. Timeline composition is Phase 5.5 scope. | N/A |
| `get_count(...)` | — | **DEFERRED** | No current consumer. Count queries are Phase 5.5 scope. | N/A |
| `AlertRepository` abstraction | — | **NOT NEEDED** | A single `AlertPersistence` class is sufficient. The repository pattern adds indirection without value for a single SQLite-backed store. | N/A |
| `AlertTimelineQueryService` | — | **NOT NEEDED** | Timeline queries are deferred. The persistence layer itself provides the query methods above. | N/A |

### 2.2 Final Minimum API

```python
class AlertPersistence:
    """SQLite-backed persistence for Alert objects.
    
    Thread-safe. Persistence failures are logged but do not disrupt
    the detection pipeline.
    """
    
    def __init__(
        self,
        db_path: str | Path,
        max_alerts: int = 10_000,
    ) -> None: ...
    
    def initialize(self) -> None: ...
    
    def save_alert(self, alert: Alert) -> bool: ...
    
    def load_alert(self, alert_id: UUID) -> Alert | None: ...
    
    def list_recent(self, limit: int = 100) -> list[Alert]: ...
    
    def list_by_entity(self, entity_key: str, limit: int = 50) -> list[Alert]: ...
    
    def list_by_incident(self, incident_id: UUID, limit: int = 100) -> list[Alert]: ...
    
    def close(self) -> None: ...
```

**Total new methods**: 6 (initialize, save_alert, load_alert, list_recent, list_by_entity, list_by_incident, close)

**Deferred to Phase 5.5+**: timeline queries, count queries, repository abstraction, timeline query service.

---

## 3. Component List

### 3.1 New Components (2)

| Component | Purpose | Pattern |
|-----------|---------|---------|
| `AlertPersistence` | SQLite-backed alert storage with bounded retention | Follows `EntityBehaviorPersistence` / `AnalystAnnotationPersistence` pattern |
| `AlertPersistenceConfig` | Configuration dataclass for alert persistence | Follows `BehaviorPersistenceConfig` / `AnalystAnnotationConfig` pattern |

### 3.2 Modified Components (3)

| Component | Change | Reason |
|-----------|--------|--------|
| `AlertManager` | Call `persistence.save_alert()` after successful enqueue | Wire persistence into alert dispatch path |
| `InvestigationContextService` | Add optional `AlertPersistence` dependency; query persistence for historical alerts | Enable historical alert evidence in investigation context |
| `ServiceContainer` (app/core/application.py) | Register `AlertPersistence` as singleton; wire into `InvestigationContextService` | DI wiring |

### 3.3 Configuration Components (2)

| Component | Change | Reason |
|-----------|--------|--------|
| `AlertPersistenceConfig` (app/models/configuration.py) | New dataclass | Typed configuration |
| `ConfigManager` (app/config/config_manager.py) | Parse `alert_persistence` section | Configuration loading |
| `ConfigValidator` (app/config/config_validator.py) | Validate `alert_persistence` section | Configuration validation |

### 3.4 Total New Files

- `app/alerting/alert_persistence.py` — the persistence implementation
- `tests/test_phase54_alert_persistence.py` — comprehensive tests

**Total new files**: 2  
**Total modified files**: 5

---

## 4. Alert Lifecycle Persistence Semantics

### 4.1 Chosen Model: Option B — Persist Immutable Alert Creation Record Plus Current Lifecycle State

**Rationale**:
- Alerts are immutable (`frozen=True, slots=True`). The original detection evidence must be preserved exactly as generated.
- Lifecycle state (`OPEN` → `ACKNOWLEDGED` → `CLOSED`) is mutable operational state that changes during investigation.
- Persisting both the immutable alert and its current lifecycle state allows recovery of the full investigation picture after restart.
- We do NOT persist lifecycle transition history (Option C) — that would require event sourcing, which is out of scope.

### 4.2 Storage Schema

```sql
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL,          -- JSON-serialized Alert.to_dict()
    lifecycle_state TEXT NOT NULL,  -- Current lifecycle state (OPEN/ACKNOWLEDGED/CLOSED)
    created_at TEXT NOT NULL,       -- Alert creation timestamp (for ordering/eviction)
    entity_key TEXT,                -- Canonical entity key (for indexing)
    incident_id TEXT                -- Incident association (for indexing)
);

CREATE INDEX idx_alerts_created_at ON alerts(created_at DESC);
CREATE INDEX idx_alerts_entity ON alerts(entity_key, created_at DESC);
CREATE INDEX idx_alerts_incident ON alerts(incident_id, created_at DESC);
```

### 4.3 Restart/Reload Behavior

1. On startup, `AlertPersistence.initialize()` creates tables if missing.
2. `AlertPersistence` loads all persisted alerts into an in-memory `OrderedDict` (insertion-ordered by `created_at`).
3. `AlertQueue` is populated from persisted alerts (newest first, bounded by `max_size`).
4. Lifecycle states are restored from the `lifecycle_state` column.
5. If persistence is disabled or fails, the system starts with an empty queue (same as current behavior).

**Critical invariant**: The in-memory `AlertQueue` and `AlertPersistence` are kept in sync. Lifecycle transitions (acknowledge/close) update both.

---

## 5. Retention Policy

### 5.1 Deterministic Retention (NOT LRU)

Alerts are historical security evidence, not cache entries. LRU eviction is inappropriate because it could evict recently-acknowledged or recently-closed alerts that an analyst is actively investigating.

**Retention policy**: **Oldest-first eviction based on `created_at`**.

```
when len(alerts) >= max_alerts:
    evict the alert with the oldest created_at
    (i.e., the first alert in insertion order)
```

### 5.2 Ordering and Tie-Breaking

- **Primary ordering**: `created_at` ascending (oldest first for eviction).
- **Tie-breaking**: `alert_id` (lexicographic, since UUIDs are time-based v7 or similar).
- **At exact capacity**: The oldest alert is evicted before the new one is inserted.
- **After restart**: The persisted store is loaded in `created_at` order; the oldest alerts are evicted first to fit within `max_alerts`.

### 5.3 Behavior at Capacity

```python
def save_alert(self, alert: Alert) -> bool:
    if not self._initialized:
        return False
    try:
        with self._lock:
            # Evict oldest if at capacity
            if len(self._alerts) >= self._max_alerts:
                self._evict_oldest()
            # Save new alert
            self._persist_alert(alert)
            self._alerts[alert.alert_id] = alert
            return True
    except (sqlite3.Error, TypeError) as exc:
        logger.warning("Failed to save alert %s: %s", alert.alert_id, exc)
        return False
```

### 5.4 Justification for 10,000 Max Alerts

The research report proposed 100,000. This is reduced to **10,000** for the following reasons:

1. **Physical SQLite bounds**: Phase 5.1.8 taught us that logical record bounds do not guarantee physical file-size bounds. With an average alert payload of ~2KB, 100,000 alerts = ~200MB database. 10,000 alerts = ~20MB — a more reasonable operational size.
2. **Startup/load cost**: Loading 10,000 alerts is fast (<100ms). Loading 100,000 could take seconds.
3. **Query performance**: Bounded queries on 10,000 rows with proper indexes are sub-millisecond.
4. **Analyst relevance**: Alerts older than 10,000 are unlikely to be relevant for active investigation. Historical trends can be addressed in Phase 5.5 with proper timeline queries.
5. **Consistency with AlertQueue**: The in-memory `AlertQueue` already has `max_size=10,000`. The persistence layer should match this bound to avoid inconsistency.

**Configurable**: `max_alerts` is configurable via `alert_persistence.max_alerts`.

---

## 6. Persistence Failure Semantics

### 6.1 Explicit States

Following the existing `SourceStatus` pattern from `EntityInvestigationContext` (Phase 5.3):

```python
class PersistenceStatus(str, Enum):
    #: Persistence is operational; queries return data (possibly empty)
    AVAILABLE = "AVAILABLE"
    #: Persistence could not be initialized (database unavailable, corruption, etc.)
    UNAVAILABLE = "UNAVAILABLE"
```

### 6.2 Operation-Level Semantics

| Operation | Result | Status |
|-----------|--------|--------|
| Successful read, zero records | `[]` (empty list) or `None` | `AVAILABLE` |
| Successful read, with records | List of alerts | `AVAILABLE` |
| Database unavailable (file missing, permission denied) | `[]` or `None` | `UNAVAILABLE` |
| Database corruption | `[]` or `None` | `UNAVAILABLE` |
| Write failure | `False` (save_alert returns False) | `UNAVAILABLE` (for that write) |
| Query failure | `[]` (empty list) | `UNAVAILABLE` (for that query) |

### 6.3 Critical Invariant

**`UNAVAILABLE` must never masquerade as `AVAILABLE` with empty results.**

The `InvestigationContextService` already distinguishes these via `SourceStatus`. The alert persistence layer will report its status separately, so the investigation context can show:

```python
source_status = (
    ("alerts", PersistenceStatus.AVAILABLE),   # or UNAVAILABLE
    ("behavior", SourceStatus.AVAILABLE),
    ("annotations", SourceStatus.AVAILABLE),
    ("incident", SourceStatus.AVAILABLE),
)
```

### 6.4 Failure Propagation

- **Write failures**: Logged as warnings. Detection pipeline continues. Alert is still in-memory (AlertQueue) but not persisted.
- **Read failures**: Return empty results. Investigation context shows `UNAVAILABLE` for alerts source.
- **Initialization failures**: Persistence is marked `UNAVAILABLE`. All subsequent operations return empty/False without raising exceptions.

---

## 7. Corruption Semantics

### 7.1 What Happens on Corruption

| Scenario | Behavior |
|----------|----------|
| Database file missing | `initialize()` creates tables. `UNAVAILABLE` until first write succeeds. |
| Database cannot be opened (permission denied) | `initialize()` catches `sqlite3.DatabaseError`, sets `_initialized = False`. All operations return empty/False. |
| Schema is incompatible | `initialize()` catches `sqlite3.DatabaseError`, sets `_initialized = False`. |
| Individual row is malformed (corrupted JSON) | `load_alert()` catches `json.JSONDecodeError`, logs warning, returns `None`. Other alerts are unaffected. |
| Database is corrupted (page checksum failure) | `initialize()` catches `sqlite3.DatabaseError`, sets `_initialized = False`. |
| Disk write fails | `save_alert()` catches `sqlite3.Error`, logs warning, returns `False`. |
| Disk becomes read-only | `save_alert()` catches `sqlite3.Error`, logs warning, returns `False`. |

### 7.2 What We Do NOT Do

- **Do NOT delete or replace corrupted databases.** This would destroy evidence.
- **Do NOT attempt automatic recovery by truncating tables.** This would destroy evidence.
- **Do NOT silently continue as if nothing happened.** Failures are logged with warnings.

### 7.3 Recovery Path

If corruption is detected:
1. The database is marked `UNAVAILABLE`.
2. A warning is logged with the error details.
3. The system continues operating with in-memory alerts only.
4. An operator must manually inspect and recover the database (e.g., `sqlite3 .recover`).

---

## 8. Replay Semantics

### 8.1 Existing Replay Isolation

The `ReplayEngine` already isolates state via constructor-injected services:

```python
# From test_phase484_replay_isolation.py
engine = ReplayEngine(
    log_path=log_path,
    incident_service=IncidentService(),        # isolated
    entity_correlation_service=EntityCorrelationService(),  # isolated
)
```

Replay runs with **completely separate service instances**. Live services are untouched.

### 8.2 Replay and Alert Persistence

**Decision**: Replay does NOT use persistent storage. Replay uses in-memory `AlertQueue` only.

**Rationale**:
1. Replay is a testing/debugging tool, not a production workload.
2. Persisting replay alerts would contaminate the historical record with test data.
3. The existing pattern: `EntityBehaviorService` uses `is_replay_mode=True` to skip persistence. We follow the same pattern.
4. Replay isolation is already proven for incidents (Phase 4.8.4). Extending it to alert persistence is straightforward.

### 8.3 Implementation

```python
# In Application._register_services():
alert_persistence: AlertPersistence | None = None
if alert_persistence_cfg.enabled and not self._is_replay_mode:
    alert_persistence = AlertPersistence(
        db_path=alert_persistence_cfg.db_path,
        max_alerts=alert_persistence_cfg.max_alerts,
    )
    alert_persistence.initialize()
```

Replay mode is determined by the `ReplayEngine` constructor — it does not share the live `ServiceContainer`. Therefore, replay automatically gets `alert_persistence=None`.

**No cross-contamination is possible** because:
- Replay creates its own isolated `DecisionEngine`, `IncidentService`, `EntityCorrelationService`.
- Alert persistence is not injected into replay services.
- The `AlertQueue` used by replay is a separate instance.

---

## 9. Entity-Key Semantics

### 9.1 Canonical Entity Key

**Reuse existing `EntityCorrelationService.compute_entity_key()`**. Do NOT create a new algorithm.

```python
# From EntityCorrelationService._compute_entity_key():
# Precedence:
# 1. host + process_name → "host:process_name"
# 2. host + dst_ip → "host:dst_ip"
# 3. host alone → "host:*"
# 4. dst_ip alone → "*:dst_ip"
# 5. stable fallback → "unknown:alert_id"
```

### 9.2 Storage

The `entity_key` is computed at save time and stored in the `entity_key` column. This avoids recomputing it on every query.

### 9.3 Query Semantics

```python
def list_by_entity(self, entity_key: str, limit: int = 50) -> list[Alert]:
    """Return alerts for a specific entity key.
    
    Uses the canonical entity key from EntityCorrelationService.
    """
    if not self._initialized:
        return []
    try:
        with self._lock:
            conn = self._get_connection()
            rows = conn.execute(
                "SELECT payload FROM alerts WHERE entity_key=? ORDER BY created_at DESC LIMIT ?",
                (entity_key, limit),
            ).fetchall()
        return [self._deserialize(row[0]) for row in rows]
    except (sqlite3.Error, json.JSONDecodeError, ValueError) as exc:
        logger.warning("Failed to list alerts by entity %s: %s", entity_key, exc)
        return []
```

### 9.4 Tests Must Prove

- Alerts persisted with a canonical entity key are retrievable via `list_by_entity()`.
- The entity key matches what `EntityCorrelationService.compute_entity_key()` produces.
- No guessed or derived keys are used.

---

## 10. Configuration

### 10.1 New Configuration Section

```yaml
# config/default.yaml
alert_persistence:
  enabled: false
  db_path: "data/alerts.db"
  max_alerts: 10000
```

### 10.2 New Configuration Dataclass

```python
@dataclass(slots=True)
class AlertPersistenceConfig:
    """Alert persistence configuration.

    Attributes:
        enabled: Whether to persist alerts to SQLite.
        db_path: Path to the SQLite database file.
        max_alerts: Maximum number of alerts to retain.
    """
    enabled: bool = False
    db_path: str = "data/alerts.db"
    max_alerts: int = 10_000
```

### 10.3 Configuration Validation

```python
def _validate_alert_persistence_section(self, config: Any) -> None:
    if not isinstance(config, dict):
        raise ValidationError("alert_persistence section must be a dictionary.")
    if not isinstance(config.get("enabled", False), bool):
        raise ValidationError("alert_persistence.enabled must be a boolean.")
    if not is_non_empty_string(config.get("db_path", "")):
        raise ValidationError("alert_persistence.db_path must be a non-empty string.")
    max_alerts = config.get("max_alerts", 10_000)
    if not isinstance(max_alerts, int) or max_alerts <= 0:
        raise ValidationError("alert_persistence.max_alerts must be a positive integer.")
```

### 10.4 What We Do NOT Configure

- Multiple storage backends (SQLite only)
- Sharding or replication
- Compression or archival tiers
- Retention frameworks (fixed max_alerts only)
- Query language configuration

---

## 11. Bounds

### 11.1 Logical Bounds

| Bound | Value | Justification |
|-------|-------|---------------|
| `max_alerts` | 10,000 (configurable) | Matches AlertQueue max_size; reasonable physical size (~20MB) |
| `list_recent(limit)` | 100 (default) | Bounded query result |
| `list_by_entity(limit)` | 50 (default) | Bounded query result |
| `list_by_incident(limit)` | 100 (default) | Bounded query result |

### 11.2 Physical Bounds

| Bound | Value | Justification |
|-------|-------|---------------|
| Alert payload size | ~2KB average | `Alert.to_dict()` serializes all fields |
| Database size at max | ~20MB (10,000 × 2KB) | Reasonable for single-host deployment |
| WAL journal size | Bounded by SQLite WAL mode | Automatic checkpointing |
| Startup load time | <100ms for 10,000 alerts | Indexed queries on created_at |

### 11.3 Query Bounds

All queries use parameterized `LIMIT` clauses. No unbounded scans.

---

## 12. Security Properties

### 12.1 Parameterized SQL

All SQL queries use parameterized placeholders (`?`). No string concatenation for query construction.

### 12.2 Bounded Inputs

- `entity_key`: validated as non-empty string, max 256 characters.
- `limit`: validated as positive integer, capped at 1,000.
- `db_path`: validated as non-empty string, path traversal checked.

### 12.3 Bounded Query Results

All `SELECT` queries include `LIMIT`. No unbounded result sets.

### 12.4 Deterministic Ordering

All queries order by `created_at DESC` (newest first). Tie-breaking by `alert_id` (lexicographic).

### 12.5 Immutable Alert Reconstruction

Alerts are deserialized from JSON using `Alert.from_dict()`. The `Alert` dataclass is `frozen=True`, so reconstructed alerts cannot be mutated.

### 12.6 No SQL Injection

Parameterized queries prevent SQL injection. No user input is interpolated into SQL strings.

### 12.7 No Arbitrary Filesystem Paths

`db_path` is validated as a non-empty string. The path is resolved relative to the project root (same as existing `behavior_persistence.db_path` and `analyst_annotations.db_path`).

### 12.8 No Silent Evidence Loss

- Write failures are logged as warnings.
- Read failures return empty results (not None) with a warning log.
- The `PersistenceStatus` enum distinguishes "no evidence" from "evidence unavailable".

### 12.9 No Decision-Engine Influence

Persistence is called AFTER the decision engine has produced an alert. Persistence failures do not affect:
- Detection results
- Severity
- Confidence
- Prioritization
- Deduplication
- Suppression
- Correlation decisions
- Incident creation
- Analyst annotations

---

## 13. Performance Characteristics

### 13.1 Asymptotic Complexity

| Operation | Complexity | Notes |
|-----------|-----------|-------|
| `save_alert()` | O(log N) | SQLite INSERT with index update |
| `load_alert()` | O(1) | Primary key lookup |
| `list_recent()` | O(K log K) | K = limit, sorted by created_at |
| `list_by_entity()` | O(K log K) | K = limit, indexed by entity_key |
| `list_by_incident()` | O(K log K) | K = limit, indexed by incident_id |
| Eviction | O(log N) | DELETE with index update |

### 13.2 Expected SQLite Indexes

```sql
CREATE INDEX idx_alerts_created_at ON alerts(created_at DESC);
CREATE INDEX idx_alerts_entity ON alerts(entity_key, created_at DESC);
CREATE INDEX idx_alerts_incident ON alerts(incident_id, created_at DESC);
```

### 13.3 Expected Query Patterns

1. **Write-heavy, read-light**: Alerts are written on detection, read during investigation.
2. **Point queries**: `load_alert()` by primary key (O(1)).
3. **Range queries**: `list_recent()` by created_at DESC (indexed).
4. **Filter queries**: `list_by_entity()` and `list_by_incident()` (composite indexes).

### 13.4 Startup/Load Implications

- Loading 10,000 alerts: ~50-100ms (sequential INSERTs from SQLite).
- Loading 1,000 alerts: ~5-10ms.
- Empty database: <1ms.

### 13.5 Write Amplification

- Each `save_alert()` is a single INSERT with ON CONFLICT handling.
- No batch writes (alerts are saved individually as they are generated).
- WAL mode ensures minimal write amplification.

---

## 14. Test Plan

### 14.1 Persistence Tests

| Test | Description |
|------|-------------|
| `test_initialize_creates_tables` | Tables are created on initialize() |
| `test_save_and_load_alert` | Alert can be saved and loaded |
| `test_load_empty_when_no_data` | Loading from empty database returns None/[] |
| `test_list_recent_returns_newest_first` | Alerts are ordered by created_at DESC |
| `test_list_by_entity_returns_matching_alerts` | Entity-key query returns correct alerts |
| `test_list_by_incident_returns_matching_alerts` | Incident-id query returns correct alerts |
| `test_duplicate_alert_id_rejected` | Saving same alert_id twice is idempotent |
| `test_restart_persistence` | Alerts survive restart (save + reload) |
| `test_bounded_retention` | Oldest alerts are evicted when at capacity |
| `test_deterministic_eviction` | Eviction order is deterministic (oldest first) |
| `test_ordering_is_deterministic` | Same input produces same ordering |

### 14.2 Failure Tests

| Test | Description |
|------|-------------|
| `test_database_unavailable` | Persistence returns UNAVAILABLE when DB cannot be opened |
| `test_database_corruption` | Corrupted database is marked UNAVAILABLE, not silently recovered |
| `test_write_failure` | Write failure returns False, does not raise |
| `test_read_failure` | Read failure returns [], does not raise |
| `test_degraded_state_does_not_affect_detection` | Persistence failure does not disrupt AlertQueue |

### 14.3 Lifecycle Tests

| Test | Description |
|------|-------------|
| `test_open_alert_persistence` | OPEN alerts are persisted |
| `test_acknowledged_alert_persistence` | ACKNOWLEDGED lifecycle state is persisted |
| `test_closed_alert_persistence` | CLOSED lifecycle state is persisted |
| `test_restart_preserves_lifecycle_state` | Lifecycle state survives restart |
| `test_lifecycle_transition_updates_persistence` | Acknowledge/close updates persisted state |

### 14.4 Integration Tests

| Test | Description |
|------|-------------|
| `test_alert_queue_and_persistence_wiring` | AlertManager saves to both queue and persistence |
| `test_persistence_failure_does_not_corrupt_alert_queue` | Queue continues to work when persistence fails |
| `test_replay_isolation` | Replay does not persist alerts |
| `test_investigation_context_with_persistence` | InvestigationContextService includes historical alerts |

### 14.5 Security Tests

| Test | Description |
|------|-------------|
| `test_malformed_input` | Invalid entity_key, limit, etc. are rejected |
| `test_sql_injection_attempts` | SQL injection in entity_key is prevented |
| `test_oversized_fields` | Oversized alert fields are handled gracefully |
| `test_bounded_query_results` | Query results respect LIMIT |

### 14.6 Concurrency Tests

| Test | Description |
|------|-------------|
| `test_concurrent_saves` | Multiple threads can save alerts concurrently |
| `test_concurrent_reads_during_write` | Reads work during writes |

---

## 15. Explicit Exclusions

Phase 5.4 does NOT implement:

- [ ] Full event storage (raw telemetry persistence)
- [ ] Graph database
- [ ] Cross-entity graph queries
- [ ] Full-text search
- [ ] Dashboard or UI
- [ ] Case management platform
- [ ] ML/anomaly detection
- [ ] Automatic response/remediation
- [ ] External IOC feeds
- [ ] Lifecycle event sourcing (transition history)
- [ ] General-purpose timeline engine
- [ ] New query language
- [ ] Multiple storage backends
- [ ] Sharding or replication
- [ ] Compression or archival tiers

---

## 16. Estimated Implementation Size

| Component | Estimated Lines | Notes |
|-----------|----------------|-------|
| `AlertPersistence` | ~250 lines | SQLite-backed, thread-safe, bounded |
| `AlertPersistenceConfig` | ~15 lines | Dataclass |
| `ConfigManager` changes | ~20 lines | Parse new section |
| `ConfigValidator` changes | ~15 lines | Validate new section |
| `AlertManager` changes | ~10 lines | Call persistence.save_alert() |
| `InvestigationContextService` changes | ~30 lines | Query persistence for historical alerts |
| `Application` changes | ~20 lines | DI wiring |
| `default.yaml` changes | ~5 lines | New config section |
| Tests | ~400 lines | Comprehensive test coverage |
| **Total** | **~765 lines** | |

---

## 17. Remaining Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Storage corruption | Low | Medium | Graceful degradation to UNAVAILABLE; no silent recovery |
| Performance degradation at scale | Low | Medium | Bounded queries, indexed columns, 10,000 max |
| Scope creep | Medium | Low | Clear boundaries; reject event store, timeline, search |
| Replay contamination | Low | Medium | Replay uses in-memory only; proven isolation pattern |
| Memory pressure | Low | Low | Bounded storage, LRU eviction is deterministic (oldest-first) |
| Lifecycle state drift | Low | Medium | In-memory and persistence kept in sync; tests prove this |
| Database file growth | Low | Low | 10,000 max alerts = ~20MB; WAL mode manages journal |

---

## FINAL VERDICT

**PROCEED TO IMPLEMENTATION**

Phase 5.4 (Persistent Alert Storage Foundation) is:

- **High value**: Enables historical investigation, supports Phase 5.3 investigation context, prepares for Phase 7 dashboard.
- **Low complexity**: Reuses existing SQLite infrastructure, follows established patterns from Phase 5.1.8 and Phase 5.2.
- **Well-bounded**: Max 10,000 alerts, deterministic oldest-first eviction, read-only queries, replay-safe.
- **Roadmap-aligned**: Completes Phase 5 (enrichment/context) without jumping ahead to Phase 6 (correlation expansion) or Phase 8 (automation).
- **Low risk**: No new query language, no graph database, no distributed infrastructure, decision-neutral.

**Key design decisions that make this safe**:

1. **Persistence failures are explicit** (`AVAILABLE`/`UNAVAILABLE`), not silent.
2. **Corruption does not masquerade as empty history** — `UNAVAILABLE` is reported separately.
3. **Retention is deterministic** (oldest-first by `created_at`), not LRU.
4. **Lifecycle state is persisted** (Option B), not just the alert record.
5. **Canonical entity keys are reused** from `EntityCorrelationService`.
6. **Replay isolation is proven** — replay uses in-memory only.
7. **Bounds are defensible** — 10,000 alerts matches AlertQueue, ~20MB physical size.
8. **Failure behavior is explicit** — warnings are logged, detection continues.
9. **Test strategy covers security-critical paths** — corruption, failure, concurrency, replay isolation.

**Next step**: Phase 5.4.1 implementation.

---

## STOP CONDITION

**ARCHITECTURE GATE COMPLETE.**

Do not begin implementation until this report is reviewed and approved.

## Related Documents

- [[Architecture]]
- [[PHASE_5.4_RESEARCH_REPORT]]
- [[PHASE_5.4_FINAL_ARCHITECTURE_GATE]]
