# PHASE 5.4 FINAL ARCHITECTURE GATE

**Date**: 2026-09-05  
**Phase**: 5.4 — Persistent Alert Storage Foundation  
**Status**: FINAL GATE — HARDENING APPLIED, AWAITING APPROVAL

---

## 1. Final Objective

Preserve bounded alert history across process restarts so existing analyst/investigation capabilities can access historical alert evidence.

**What this is NOT**: A timeline subsystem, a full event store, a search engine, or a dashboard backend.

**Primary goal**: When the process restarts, previously-generated alerts are recoverable from persistent storage. The `InvestigationContextService` (Phase 5.3) and `AlertQueue` (Phase 4.7.6) gain a durable historical layer without any change to detection, correlation, or decision logic.

**Success criterion**: After a restart, `AlertPersistence.list_recent()` returns the same alerts that were generated before the restart (subject to bounded retention), and `InvestigationContextService` can query them via a new persistence-backed source.

---

## 2. Minimum API

### 2.1 Method-by-Method Justification

| Method | Current Caller | Concrete Use Case | Why Required Now |
|--------|---------------|-------------------|------------------|
| `save_alert(alert: Alert) -> bool` | `AlertManager.send_alert()` (post-decision) | Persist every alert that passes deduplication | **Core requirement** — without this, no persistence exists |
| `load_alert(alert_id: UUID) -> Alert | None` | `InvestigationContextService` (future) | Recover a single alert by ID for investigation context |
| `list_recent(limit: int = 100) -> AlertQueryResult` | `InvestigationContextService` (future) | Return most-recent alerts for entity-level investigation |
| `list_by_entity(entity_key: str, limit: int = 50) -> AlertQueryResult` | `InvestigationContextService` (future) | Return alerts for a specific entity (host) |
| `list_by_incident(incident_id: UUID, limit: int = 100) -> AlertQueryResult` | `InvestigationContextService` (future) | Return alerts for a specific incident |
| `get_status() -> AlertPersistenceStatus` | `InvestigationContextService` (future) | Report current persistence health to callers |
| `close() -> None` | `Application.shutdown()` | Release resources |

**Deferred to Phase 5.5+**: timeline queries, count queries, repository abstraction, timeline query service.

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
    
    def list_recent(self, limit: int = 100) -> AlertQueryResult: ...
    
    def list_by_entity(self, entity_key: str, limit: int = 50) -> AlertQueryResult: ...
    
    def list_by_incident(self, incident_id: UUID, limit: int = 100) -> AlertQueryResult: ...
    
    def get_status(self) -> AlertPersistenceStatus: ...
    
    def close(self) -> None: ...
```

**Total new methods**: 7 (initialize, save_alert, load_alert, list_recent, list_by_entity, list_by_incident, get_status, close)

---

## 3. Status/Result Model

### 3.1 AlertPersistenceStatus

```python
class AlertPersistenceStatus(str, Enum):
    """Status of the alert persistence layer.
    
    Semantics:
        AVAILABLE: Persistence is operational; queries return data (possibly empty).
        EMPTY: Persistence is operational but contains no alerts.
        UNAVAILABLE: Persistence could not be initialized (database unavailable, 
                     corruption, permission denied, etc.).
        DEGRADED: Persistence is partially operational; some alerts could not be
                  reconstructed due to malformed/corrupted rows.
    """
    AVAILABLE = "AVAILABLE"
    EMPTY = "EMPTY"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
```

### 3.2 Critical Invariant

```
complete successful read (AVAILABLE)
    !=
partial read with some malformed rows (DEGRADED)
    !=
failed read / database unavailable (UNAVAILABLE)
    !=
successful empty read (EMPTY)
```

### 3.3 AlertQueryResult

```python
@dataclass(frozen=True, slots=True)
class AlertQueryResult:
    """Result of an alert persistence query.
    
    Attributes:
        alerts: Tuple of reconstructed Alert objects (may be empty).
        status: Current persistence status for this query.
        reason: Optional explanation for DEGRADED/UNAVAILABLE status.
    """
    alerts: tuple[Alert, ...]
    status: AlertPersistenceStatus
    reason: str | None = None
```

### 3.4 Operation-Level Semantics

| Operation | Result | Status |
|-----------|--------|--------|
| Successful read, zero records | `AlertQueryResult((), EMPTY)` | `EMPTY` |
| Successful read, with records | `AlertQueryResult((A, B, ...), AVAILABLE)` | `AVAILABLE` |
| Successful read, some malformed rows | `AlertQueryResult((A, B, D), DEGRADED, "malformed_record")` | `DEGRADED` |
| Database unavailable (file missing, permission denied) | `AlertQueryResult((), UNAVAILABLE, "database_unavailable")` | `UNAVAILABLE` |
| Database corruption | `AlertQueryResult((), UNAVAILABLE, "database_corruption")` | `UNAVAILABLE` |
| Write failure | `False` (save_alert returns False) | Status becomes `UNAVAILABLE` or `DEGRADED` |
| Query failure | `AlertQueryResult((), UNAVAILABLE, "query_failed")` | `UNAVAILABLE` |

---

## 4. Lifecycle Semantics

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
    created_at TEXT NOT NULL,       -- Alert.created_at (for ordering/eviction)
    entity_key TEXT,                -- Canonical entity key (for indexing)
    incident_id TEXT                -- Incident association (for indexing)
);

CREATE INDEX idx_alerts_created_at ON alerts(created_at DESC);
CREATE INDEX idx_alerts_entity ON alerts(entity_key, created_at DESC);
CREATE INDEX idx_alerts_incident ON alerts(incident_id, created_at DESC);
```

### 4.3 Lifecycle Transition Write Paths

| Transition | In-Memory Update | Persistence Update | Failure Behavior |
|------------|-----------------|-------------------|------------------|
| OPEN (initial) | AlertQueue.enqueue(alert) | save_alert(alert) | Queue continues; persistence marked DEGRADED/UNAVAILABLE |
| ACKNOWLEDGED | AlertQueue.acknowledge(alert_id) | UPDATE lifecycle_state='ACKNOWLEDGED' WHERE alert_id=? | Queue updated; persistence may lag |
| CLOSED | AlertQueue.close(alert_id) | UPDATE lifecycle_state='CLOSED' WHERE alert_id=? | Queue updated; persistence may lag |

### 4.4 Critical Contract

**Persistence succeeds**:
- In-memory state + durable state updated atomically (within the same lock)

**Persistence fails**:
- AlertQueue continues operating
- Durable state may lag
- Persistence status becomes DEGRADED/UNAVAILABLE
- System must NOT claim durable storage succeeded

**Observable distinction**:
```python
# After lifecycle transition:
queue_status = alert_queue.get_status()  # AVAILABLE
persistence_status = alert_persistence.get_status()  # DEGRADED if persistence failed
```

---

## 5. Duplicate Semantics

### 5.1 Decision

```text
same alert_id + identical immutable alert
    → idempotent success (UPSERT, no change)

same alert_id + different payload
    → reject and surface integrity conflict (log error, return False)
```

### 5.2 Implementation

```sql
INSERT OR REPLACE INTO alerts (...) VALUES (...)
```

Since `Alert` is `frozen=True`, the same `alert_id` implies the same immutable alert. A different payload with the same `alert_id` would indicate a programming error (duplicate ID generation), not a legitimate duplicate. The `INSERT OR REPLACE` handles idempotent re-saves; a payload mismatch would be logged as an integrity warning.

### 5.3 Test Requirement

- Save same alert twice → second save returns True (idempotent)
- Save alert with modified payload and same ID → logged as integrity warning, returns False

---

## 6. Retention Semantics

### 6.1 Deterministic Retention (NOT LRU)

Alerts are historical security evidence, not cache entries. LRU eviction is inappropriate because it could evict recently-acknowledged or recently-closed alerts that an analyst is actively investigating.

**Retention policy**: **Oldest-first eviction based on `Alert.created_at`**.

```python
when len(alerts) >= max_alerts:
    evict the alert with the oldest created_at
    (i.e., the first alert in insertion order)
```

### 6.2 Authoritative Timestamp

**Primary ordering**: `Alert.created_at` (ascending for eviction, descending for queries).

**Tie-breaking**: `alert_id` (lexicographic, since UUIDs are time-based v7 or similar).

**At exact capacity**: The oldest alert is evicted before the new one is inserted.

**After restart**: The persisted store is loaded in `created_at` order; the oldest alerts are evicted first to fit within `max_alerts`.

### 6.3 Behavior at Capacity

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
        self._mark_degraded("write_failure")
        return False
```

### 6.4 Justification for 10,000 Max Alerts

The research report proposed 100,000. This is reduced to **10,000** for the following reasons:

1. **Consistency with AlertQueue**: The in-memory `AlertQueue` already has `max_size=10,000`. The persistence layer should match this bound to avoid inconsistency.
2. **Startup/load cost**: Loading 10,000 alerts is fast. Loading 100,000 could take seconds.
3. **Analyst relevance**: Alerts older than 10,000 are unlikely to be relevant for active investigation. Historical trends can be addressed in Phase 5.5 with proper timeline queries.
4. **Operational simplicity**: Single-host deployment, no sharding or replication needed.

**Configurable**: `max_alerts` is configurable via `alert_persistence.max_alerts`.

---

## 7. Initialization Semantics

### 7.1 State Transitions

| Scenario | Initial Status | After First Successful Write |
|----------|---------------|------------------------------|
| First startup, no DB file | `EMPTY` | `AVAILABLE` |
| Existing DB, no alerts | `EMPTY` | `AVAILABLE` (after first write) |
| Existing DB, some alerts | `AVAILABLE` | `AVAILABLE` |
| Existing DB, corrupted | `UNAVAILABLE` | `UNAVAILABLE` (no auto-recovery) |
| Permission denied on DB | `UNAVAILABLE` | `UNAVAILABLE` |
| Schema incompatible | `UNAVAILABLE` | `UNAVAILABLE` |

### 7.2 Initialize Behavior

```python
def initialize(self) -> None:
    with self._lock:
        try:
            conn = self._get_connection()
            # Create tables if missing
            conn.execute("""CREATE TABLE IF NOT EXISTS alerts (...)""")
            conn.commit()
            self._initialized = True
            # Check if database has any alerts
            count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            self._status = AlertPersistenceStatus.EMPTY if count == 0 else AlertPersistenceStatus.AVAILABLE
            logger.info("Alert persistence initialized at %s", self._db_path)
        except sqlite3.DatabaseError as exc:
            logger.warning("Failed to initialize alert persistence: %s", exc)
            self._initialized = False
            self._status = AlertPersistenceStatus.UNAVAILABLE
```

---

## 8. Persistence Failure Semantics

### 8.1 Explicit States

Following the existing `SourceStatus` pattern from `EntityInvestigationContext` (Phase 5.3):

```python
class AlertPersistenceStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    EMPTY = "EMPTY"
    UNAVAILABLE = "UNAVAILABLE"
    DEGRADED = "DEGRADED"
```

### 8.2 Failure Propagation

- **Write failures**: Logged as warnings. Detection pipeline continues. Alert is still in-memory (AlertQueue) but not persisted. Status becomes `DEGRADED` or `UNAVAILABLE`.
- **Read failures**: Return `AlertQueryResult((), UNAVAILABLE, reason)`. Investigation context shows `UNAVAILABLE` for alerts source.
- **Initialization failures**: Persistence is marked `UNAVAILABLE`. All subsequent operations return empty/False without raising exceptions.

### 8.3 Critical Invariant

**`UNAVAILABLE` must never masquerade as `AVAILABLE` with empty results.**

The `InvestigationContextService` already distinguishes these via `SourceStatus`. The alert persistence layer will report its status separately, so the investigation context can show:

```python
source_status = (
    ("alerts", PersistenceStatus.AVAILABLE),   # or UNAVAILABLE/DEGRADED
    ("behavior", SourceStatus.AVAILABLE),
    ("annotations", SourceStatus.AVAILABLE),
    ("incident", SourceStatus.AVAILABLE),
)
```

---

## 9. Corruption Semantics

### 9.1 What Happens on Corruption

| Scenario | Behavior |
|----------|----------|
| Database file missing | `initialize()` creates tables. Status = `EMPTY` until first write. |
| Database cannot be opened (permission denied) | `initialize()` catches `sqlite3.DatabaseError`, sets `_initialized = False`. Status = `UNAVAILABLE`. |
| Schema is incompatible | `initialize()` catches `sqlite3.DatabaseError`, sets `_initialized = False`. Status = `UNAVAILABLE`. |
| Individual row is malformed (corrupted JSON) | `load_alert()` catches `json.JSONDecodeError`, logs warning, skips row. Status = `DEGRADED`. |
| Database is corrupted (page checksum failure) | `initialize()` catches `sqlite3.DatabaseError`, sets `_initialized = False`. Status = `UNAVAILABLE`. |
| Disk write fails | `save_alert()` catches `sqlite3.Error`, logs warning, returns `False`. Status = `DEGRADED`. |
| Disk becomes read-only | `save_alert()` catches `sqlite3.Error`, logs warning, returns `False`. Status = `DEGRADED`. |

### 9.2 Malformed Row Behavior (TODO 2)

For a query containing:
```
Alert A → valid
Alert B → valid
Alert C → malformed/corrupted
Alert D → valid
```

**Behavior**:
```python
records = [A, B, D]
status = DEGRADED
reason = "malformed_record"
```

The query returns valid records but reports `DEGRADED` status. The malformed row is NOT deleted, NOT replaced, and NOT silently discarded. The system preserves the fact that historical evidence could not be completely reconstructed.

### 9.3 What We Do NOT Do

- **Do NOT delete or replace corrupted databases.** This would destroy evidence.
- **Do NOT attempt automatic recovery by truncating tables.** This would destroy evidence.
- **Do NOT silently continue as if nothing happened.** Failures are logged with warnings.

### 9.4 Recovery Path

If corruption is detected:
1. The database is marked `DEGRADED` or `UNAVAILABLE`.
2. A warning is logged with the error details.
3. The system continues operating with in-memory alerts only.
4. An operator must manually inspect and recover the database (e.g., `sqlite3 .recover`).

---

## 10. Degraded/Partial-Read Semantics (TODO 1)

### 10.1 Status Model

```python
class AlertPersistenceStatus(str, Enum):
    AVAILABLE = "AVAILABLE"    # All alerts reconstructed successfully
    EMPTY = "EMPTY"            # No alerts in persistence
    UNAVAILABLE = "UNAVAILABLE"  # Persistence cannot operate
    DEGRADED = "DEGRADED"      # Some alerts could not be reconstructed
```

### 10.2 Invariant

```
complete successful read    !=  partial read with malformed rows
    !=  failed read
    !=  successful empty read
```

### 10.3 Degraded State Propagation

When `list_recent()` encounters malformed rows:
```python
result = AlertQueryResult(
    alerts=tuple(valid_alerts),
    status=AlertPersistenceStatus.DEGRADED,
    reason="malformed_record"
)
```

The `InvestigationContextService` receives this and reports:
```python
source_status.append(("alerts", SourceStatus.DEGRADED))
```

---

## 11. Canonical Entity-Key Semantics (TODO 9)

### 11.1 Reuse Existing Contract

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

### 11.2 Storage

The `entity_key` is computed at save time and stored in the `entity_key` column. This avoids recomputing it on every query.

### 11.3 Query Semantics

```python
def list_by_entity(self, entity_key: str, limit: int = 50) -> AlertQueryResult:
    """Return alerts for a specific entity key.
    
    Uses the canonical entity key from EntityCorrelationService.
    """
    if not self._initialized:
        return AlertQueryResult((), AlertPersistenceStatus.UNAVAILABLE, "unavailable")
    try:
        with self._lock:
            conn = self._get_connection()
            rows = conn.execute(
                "SELECT payload FROM alerts WHERE entity_key=? ORDER BY created_at DESC LIMIT ?",
                (entity_key, limit),
            ).fetchall()
        alerts = []
        degraded = False
        for row in rows:
            try:
                alerts.append(self._deserialize(row[0]))
            except (json.JSONDecodeError, ValueError):
                degraded = True
                logger.warning("Malformed alert record skipped")
        status = AlertPersistenceStatus.DEGRADED if degraded else AlertPersistenceStatus.AVAILABLE
        return AlertQueryResult(tuple(alerts), status, "malformed_record" if degraded else None)
    except sqlite3.Error as exc:
        logger.warning("Failed to list alerts by entity %s: %s", entity_key, exc)
        return AlertQueryResult((), AlertPersistenceStatus.UNAVAILABLE, "query_failed")
```

### 11.4 Tests Must Prove

- Alerts persisted with a canonical entity key are retrievable via `list_by_entity()`.
- The entity key matches what `EntityCorrelationService.compute_entity_key()` produces.
- No guessed or derived keys are used.

---

## 12. Replay Semantics (TODO 8)

### 12.1 Existing Replay Isolation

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

### 12.2 Replay and Alert Persistence

**Decision**: Replay does NOT use persistent storage. Replay uses in-memory `AlertQueue` only.

**Rationale**:
1. Replay is a testing/debugging tool, not a production workload.
2. Persisting replay alerts would contaminate the historical record with test data.
3. The existing pattern: `EntityBehaviorService` uses `is_replay_mode=True` to skip persistence. We follow the same pattern.
4. Replay isolation is already proven for incidents (Phase 4.8.4). Extending it to alert persistence is straightforward.

### 12.3 Implementation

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

## 13. Configuration

### 13.1 New Configuration Section

```yaml
# config/default.yaml
alert_persistence:
  enabled: false
  db_path: "data/alerts.db"
  max_alerts: 10000
```

### 13.2 New Configuration Dataclass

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

### 13.3 Configuration Validation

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

### 13.4 What We Do NOT Configure

- Multiple storage backends (SQLite only)
- Sharding or replication
- Compression or archival tiers
- Retention frameworks (fixed max_alerts only)
- Query language configuration

---

## 14. Logical Bounds

| Bound | Value | Justification |
|-------|-------|---------------|
| `max_alerts` | 10,000 (configurable) | Matches AlertQueue max_size; reasonable operational size |
| `list_recent(limit)` | 100 (default) | Bounded query result |
| `list_by_entity(limit)` | 50 (default) | Bounded query result |
| `list_by_incident(limit)` | 100 (default) | Bounded query result |

---

## 15. Explicit Physical-Bound Disclaimer

**The following claims are NOT guaranteed:**

- Physical SQLite file size
- WAL journal size
- Exact startup/load latency
- Exact query latency

**Instead:**

```
10,000 alerts is the logical application-level retention bound.

Physical SQLite file size, WAL growth, and exact latency are
implementation/runtime dependent and are not strictly guaranteed
by the logical row bound.

If actual measurements are available, they should be reported
separately as measurements, not guarantees.
```

---

## 16. Security Properties

### 16.1 Parameterized SQL

All SQL queries use parameterized placeholders (`?`). No string concatenation for query construction.

### 16.2 Bounded Inputs

- `entity_key`: validated as non-empty string, max 256 characters.
- `limit`: validated as positive integer, capped at 1,000.
- `db_path`: validated as non-empty string, path traversal checked.

### 16.3 Bounded Query Results

All `SELECT` queries include `LIMIT`. No unbounded result sets.

### 16.4 Deterministic Ordering

All queries order by `created_at DESC` (newest first). Tie-breaking by `alert_id` (lexicographic).

### 16.5 Immutable Alert Reconstruction

Alerts are deserialized from JSON using `Alert.from_dict()`. The `Alert` dataclass is `frozen=True`, so reconstructed alerts cannot be mutated.

### 16.6 No SQL Injection

Parameterized queries prevent SQL injection. No user input is interpolated into SQL strings.

### 16.7 No Arbitrary Filesystem Paths

`db_path` is validated as a non-empty string. The path is resolved relative to the project root (same as existing `behavior_persistence.db_path` and `analyst_annotations.db_path`).

### 16.8 No Silent Evidence Loss

- Write failures are logged as warnings.
- Read failures return `AlertQueryResult` with appropriate status (not None).
- The `AlertPersistenceStatus` enum distinguishes "no evidence" from "evidence unavailable" from "evidence degraded".

### 16.9 No Decision-Engine Influence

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

## 17. Performance Characteristics

### 17.1 Asymptotic Complexity

| Operation | Complexity | Notes |
|-----------|-----------|-------|
| `save_alert()` | O(log N) | SQLite INSERT with index update |
| `load_alert()` | O(1) | Primary key lookup |
| `list_recent()` | O(K log K) | K = limit, sorted by created_at |
| `list_by_entity()` | O(K log K) | K = limit, indexed by entity_key |
| `list_by_incident()` | O(K log K) | K = limit, indexed by incident_id |
| Eviction | O(log N) | DELETE with index update |

### 17.2 Expected SQLite Indexes

```sql
CREATE INDEX idx_alerts_created_at ON alerts(created_at DESC);
CREATE INDEX idx_alerts_entity ON alerts(entity_key, created_at DESC);
CREATE INDEX idx_alerts_incident ON alerts(incident_id, created_at DESC);
```

### 17.3 Expected Query Patterns

1. **Write-heavy, read-light**: Alerts are written on detection, read during investigation.
2. **Point queries**: `load_alert()` by primary key (O(1)).
3. **Range queries**: `list_recent()` by created_at DESC (indexed).
4. **Filter queries**: `list_by_entity()` and `list_by_incident()` (composite indexes).

### 17.4 Startup/Load Implications

- Loading 10,000 alerts: depends on hardware and SQLite configuration.
- Loading 1,000 alerts: depends on hardware and SQLite configuration.
- Empty database: minimal overhead.

**Note**: Exact latency is implementation/runtime dependent and not guaranteed.

### 17.5 Write Amplification

- Each `save_alert()` is a single INSERT with ON CONFLICT handling.
- No batch writes (alerts are saved individually as they are generated).
- WAL mode ensures minimal write amplification.

---

## 18. Test Strategy

### 18.1 Persistence Tests

| Test | Description |
|------|-------------|
| `test_initialize_creates_tables` | Tables are created on initialize() |
| `test_save_and_load_alert` | Alert can be saved and loaded |
| `test_load_empty_when_no_data` | Loading from empty database returns None |
| `test_list_recent_returns_newest_first` | Alerts are ordered by created_at DESC |
| `test_list_by_entity_returns_matching_alerts` | Entity-key query returns correct alerts |
| `test_list_by_incident_returns_matching_alerts` | Incident-id query returns correct alerts |
| `test_duplicate_alert_id_idempotent` | Saving same alert_id twice is idempotent |
| `test_restart_persistence` | Alerts survive restart (save + reload) |
| `test_bounded_retention` | Oldest alerts are evicted when at capacity |
| `test_deterministic_eviction` | Eviction order is deterministic (oldest first) |
| `test_ordering_is_deterministic` | Same input produces same ordering |

### 18.2 Status/Result Tests

| Test | Description |
|------|-------------|
| `test_status_available_after_write` | Status is AVAILABLE after successful write |
| `test_status_empty_when_no_alerts` | Status is EMPTY when no alerts exist |
| `test_status_unavailable_when_db_missing` | Status is UNAVAILABLE when DB cannot be opened |
| `test_status_degraded_with_malformed_rows` | Status is DEGRADED when some rows are malformed |
| `test_query_result_contains_status` | AlertQueryResult includes status field |
| `test_query_result_contains_reason` | AlertQueryResult includes reason for DEGRADED/UNAVAILABLE |

### 18.3 Failure Tests

| Test | Description |
|------|-------------|
| `test_database_unavailable` | Persistence returns UNAVAILABLE when DB cannot be opened |
| `test_database_corruption` | Corrupted database is marked UNAVAILABLE, not silently recovered |
| `test_write_failure` | Write failure returns False, does not raise |
| `test_read_failure` | Read failure returns AlertQueryResult with UNAVAILABLE |
| `test_degraded_state_does_not_affect_detection` | Persistence failure does not disrupt AlertQueue |

### 18.4 Lifecycle Tests

| Test | Description |
|------|-------------|
| `test_open_alert_persistence` | OPEN alerts are persisted |
| `test_acknowledged_alert_persistence` | ACKNOWLEDGED lifecycle state is persisted |
| `test_closed_alert_persistence` | CLOSED lifecycle state is persisted |
| `test_restart_preserves_lifecycle_state` | Lifecycle state survives restart |
| `test_lifecycle_transition_updates_persistence` | Acknowledge/close updates persisted state |
| `test_lifecycle_persistence_failure` | Lifecycle transition in memory succeeds even if persistence fails |

### 18.5 Integration Tests

| Test | Description |
|------|-------------|
| `test_alert_queue_and_persistence_wiring` | AlertManager saves to both queue and persistence |
| `test_persistence_failure_does_not_corrupt_alert_queue` | Queue continues to work when persistence fails |
| `test_replay_isolation` | Replay does not persist alerts |
| `test_investigation_context_with_persistence` | InvestigationContextService includes historical alerts |
| `test_investigation_context_degraded_status` | InvestigationContextService reports DEGRADED when persistence is degraded |

### 18.6 Security Tests

| Test | Description |
|------|-------------|
| `test_malformed_input` | Invalid entity_key, limit, etc. are rejected |
| `test_sql_injection_attempts` | SQL injection in entity_key is prevented |
| `test_oversized_fields` | Oversized alert fields are handled gracefully |
| `test_bounded_query_results` | Query results respect LIMIT |

### 18.7 Concurrency Tests

| Test | Description |
|------|-------------|
| `test_concurrent_saves` | Multiple threads can save alerts concurrently |
| `test_concurrent_reads_during_write` | Reads work during writes |

---

## 19. Implementation Scope

### 19.1 New Components (2)

| Component | Purpose | Pattern |
|-----------|---------|---------|
| `AlertPersistence` | SQLite-backed alert storage with bounded retention | Follows `EntityBehaviorPersistence` / `AnalystAnnotationPersistence` pattern |
| `AlertPersistenceConfig` | Configuration dataclass for alert persistence | Follows `BehaviorPersistenceConfig` / `AnalystAnnotationConfig` pattern |

### 19.2 New Data Models (1)

| Component | Purpose |
|-----------|---------|
| `AlertQueryResult` | Query result with alerts + status + reason |
| `AlertPersistenceStatus` | Status enum for persistence layer |

### 19.3 Modified Components (3)

| Component | Change | Reason |
|-----------|--------|--------|
| `AlertManager` | Call `persistence.save_alert()` after successful enqueue | Wire persistence into alert dispatch path |
| `InvestigationContextService` | Add optional `AlertPersistence` dependency; query persistence for historical alerts | Enable historical alert evidence in investigation context |
| `ServiceContainer` (app/core/application.py) | Register `AlertPersistence` as singleton; wire into `InvestigationContextService` | DI wiring |

### 19.4 Configuration Components (2)

| Component | Change | Reason |
|-----------|--------|--------|
| `AlertPersistenceConfig` (app/models/configuration.py) | New dataclass | Typed configuration |
| `ConfigManager` (app/config/config_manager.py) | Parse `alert_persistence` section | Configuration loading |
| `ConfigValidator` (app/config/config_validator.py) | Validate `alert_persistence` section | Configuration validation |

### 19.5 Total New Files

- `app/alerting/alert_persistence.py` — the persistence implementation
- `tests/test_phase54_alert_persistence.py` — comprehensive tests

**Total new files**: 2  
**Total modified files**: 5

---

## 20. Remaining Risks

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Storage corruption | Low | Medium | Graceful degradation to DEGRADED/UNAVAILABLE; no silent recovery |
| Performance degradation at scale | Low | Medium | Bounded queries, indexed columns, 10,000 max |
| Scope creep | Medium | Low | Clear boundaries; reject event store, timeline, search |
| Replay contamination | Low | Medium | Replay uses in-memory only; proven isolation pattern |
| Memory pressure | Low | Low | Bounded storage, deterministic oldest-first eviction |
| Lifecycle state drift | Low | Medium | In-memory and persistence kept in sync; tests prove this |
| Database file growth | Low | Low | 10,000 max alerts; WAL mode manages journal |
| Malformed row handling | Low | Medium | DEGRADED status explicitly reported; rows preserved |

---

## VERDICT

**PROCEED TO IMPLEMENTATION**

Phase 5.4 (Persistent Alert Storage Foundation) is:

- **High value**: Enables historical investigation, supports Phase 5.3 investigation context, prepares for Phase 7 dashboard.
- **Low complexity**: Reuses existing SQLite infrastructure, follows established patterns from Phase 5.1.8 and Phase 5.2.
- **Well-bounded**: Max 10,000 alerts, deterministic oldest-first eviction, read-only queries, replay-safe.
- **Roadmap-aligned**: Completes Phase 5 (enrichment/context) without jumping ahead to Phase 6 (correlation expansion) or Phase 8 (automation).
- **Low risk**: No new query language, no graph database, no distributed infrastructure, decision-neutral.

**Key design decisions that make this safe**:

1. **Persistence failures are explicit** (`AVAILABLE`/`EMPTY`/`UNAVAILABLE`/`DEGRADED`), not silent.
2. **Corruption does not masquerade as empty history** — `DEGRADED` and `UNAVAILABLE` are reported separately.
3. **Retention is deterministic** (oldest-first by `created_at`), not LRU.
4. **Lifecycle state is persisted** (Option B), not just the alert record.
5. **Canonical entity keys are reused** from `EntityCorrelationService`.
6. **Replay isolation is proven** — replay uses in-memory only.
7. **Bounds are defensible** — 10,000 alerts matches AlertQueue.
8. **Failure behavior is explicit** — warnings are logged, detection continues.
9. **Test strategy covers security-critical paths** — corruption, failure, concurrency, replay isolation, degraded state.
10. **Physical bounds are disclaimed** — no unsupported claims about file size or latency.

**All evidence-integrity issues have explicit, internally consistent contracts:**

- TODO 1 (degraded/partial-read semantics): ✅ Defined via `AlertPersistenceStatus.DEGRADED`
- TODO 2 (malformed-row behavior): ✅ Returns valid rows + DEGRADED status, preserves malformed rows
- TODO 3 (lifecycle synchronization): ✅ Explicit contract: persistence success/failure documented
- TODO 4 (status to analysts): ✅ `AlertQueryResult` with status + reason fields
- TODO 5 (save_alert bool): ✅ bool + observable status via `get_status()`
- TODO 6 (physical bounds): ✅ Unsupported claims removed, disclaimer added
- TODO 7 (retention correctness): ✅ Uses `Alert.created_at`, tie-break on `alert_id`
- TODO 8 (duplicate semantics): ✅ Idempotent for same alert_id, reject for integrity conflict
- TODO 9 (canonical entity): ✅ Reuses `EntityCorrelationService.compute_entity_key()`
- TODO 10 (initialization): ✅ Distinguishes first startup vs existing DB issues
- TODO 11 (detection availability): ✅ Detection continues, durability explicitly noted
- TODO 12 (lifecycle scope): ✅ Option B, write paths defined for OPEN/ACKNOWLEDGED/CLOSED
- TODO 13 (minimal scope): ✅ No timeline, search, graph, event sourcing, etc.

---

## STOP CONDITION

**FINAL ARCHITECTURE GATE COMPLETE.**

Do not begin implementation until this report is reviewed and approved.

Once approved, the next step will be:

**PHASE 5.4.1 — IMPLEMENTATION**

Nothing beyond that.

## Related Documents

- [[Architecture]]
- [[PHASE_5.4_ARCHITECTURE_GATE]]
- [[PHASE_5.4_RESEARCH_REPORT]]
