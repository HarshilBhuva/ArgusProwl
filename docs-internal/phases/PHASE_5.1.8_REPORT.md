# Phase 5.1.8 — Bounded Persistence of Entity-Behavior State Report

## 1. Research Conclusion

### Candidate Evaluation

| Candidate | Analyst Value | Complexity | Poisoning Risk | Decision Impact | Selected |
|-----------|--------------|------------|----------------|-----------------|----------|
| Bounded persistence | High | Low | Low | None | **YES** |
| Analyst feedback | Medium | Medium | High | Potential | No |
| Suppression/tuning | Medium | Medium | Medium | Yes | No |
| ATT&CK context | Low | High | Low | None | No (out of scope) |
| Better querying | Medium | Medium | Low | None | Deferred |
| Evidence-based prioritization | High | High | Medium | **Yes** | No |

### Selected Capability: Bounded Persistence of Entity-Behavior/Baseline State

**Why this was selected:**
1. **Highest value with lowest risk** — Enables state continuity across restarts without changing any decision logic
2. **Uses existing infrastructure** — Leverages SQLite storage already present in the codebase
3. **Fully backward compatible** — Disabled by default; no configuration changes required
4. **Decision-neutral** — Persistence is read-only from the detection pipeline's perspective
5. **Enables future capabilities** — Foundation for analyst feedback, suppression, and querying

**Why other candidates were rejected:**
- **Evidence-based alert prioritization** would require changing the alert decision contract (severity/priority/confidence), violating the existing decision-neutral behavior contract
- **Analyst feedback** introduces poisoning risk from untrusted input
- **Suppression/tuning** changes alert decisions
- **ATT&CK context** is explicitly out of scope per CURRENT_STATE.md

---

## 2. Contract Definition

### Public API

```python
class EntityBehaviorPersistence:
    def __init__(self, db_path: str | Path, max_profiles: int = 100000) -> None: ...
    def initialize(self) -> None: ...
    def load_profiles(self, max_profiles: int | None = None) -> tuple[dict, dict]: ...
    def save_profile(self, profile, value_counts) -> None: ...
    def save_all(self, profiles, value_counts) -> None: ...
    def delete_profile(self, profile_key: str) -> None: ...
    def get_profile_count(self) -> int: ...
    def close(self) -> None: ...

class EntityBehaviorService:
    def __init__(self, ..., persistence: EntityBehaviorPersistence | None = None) -> None: ...
    def persist_state(self) -> None: ...
    def should_persist(self) -> bool: ...
```

### Ownership of State
- `EntityBehaviorService` owns the in-memory state
- `EntityBehaviorPersistence` is a write-through cache (optional)
- State is loaded on service initialization, saved on shutdown or periodically

### Lifecycle/Retention Semantics
- State is loaded from SQLite on startup if persistence is enabled
- State is saved on application shutdown
- Periodic saves occur every 60 seconds (configurable)
- LRU eviction applies to both in-memory and persisted state

### Resource Bounds
- `max_profiles`: Maximum profiles to persist (default: 100,000)
- `max_values_per_profile`: Enforced by existing `BoundedValueSet`
- SQLite WAL mode for concurrent read/write
- No unbounded growth — LRU eviction on both layers

### Failure Behavior
- Persistence failures are logged but do not disrupt detection
- Corrupted database returns empty state (graceful degradation)
- Service continues operating in memory-only mode if persistence fails

### Concurrency Behavior
- Thread-safe via `threading.RLock`
- SQLite WAL mode allows concurrent readers
- Atomic save/load operations

### Replay Behavior
- Replay mode (`is_replay_mode=True`) disables persistence loading
- Replay uses fresh in-memory state only
- No state leakage between replay and live

### Configuration
```yaml
behavior_persistence:
  enabled: false  # Disabled by default
  db_path: "data/behavior_state.db"
  save_interval_seconds: 60.0
  max_profiles: 100000
```

### Security/Poisoning Controls
- No external input to persistence layer
- Database path validated as non-empty string
- Schema version tracked for migration safety
- Corrupted data is skipped, not propagated

### Decision Neutrality
**Explicitly unchanged:**
- severity
- priority
- detector confidence
- contextual confidence
- fingerprint
- deduplication
- incident association
- lifecycle

---

## 3. Files Changed

| File | Change | Description |
|------|--------|-------------|
| `app/behavior/entity_behavior_persistence.py` | **NEW** | SQLite-backed persistence layer |
| `app/behavior/entity_behavior_service.py` | Modified | Added persistence integration |
| `app/behavior/__init__.py` | Modified | Export new class |
| `app/models/configuration.py` | Modified | Added `BehaviorPersistenceConfig` |
| `app/config/config_validator.py` | Modified | Added validation for new config |
| `app/config/config_manager.py` | Modified | Added config loading |
| `app/core/application.py` | Modified | Wired persistence to DI container |
| `tests/test_phase518_bounded_persistence.py` | **NEW** | 23 comprehensive tests |
| `config/default.yaml` | No change | Persistence disabled by default |

**Summary**: 1 new file, 6 modified files, 1 new test file, ~400 net additions

---

## 4. Public API/Config Changes

### New Configuration Section
```yaml
behavior_persistence:
  enabled: false
  db_path: "data/behavior_state.db"
  save_interval_seconds: 60.0
  max_profiles: 100000
```

### New Classes
- `EntityBehaviorPersistence` — SQLite persistence layer
- `BehaviorPersistenceConfig` — Configuration dataclass

### Modified Classes
- `EntityBehaviorService` — Added `persistence` parameter, `persist_state()`, `should_persist()` methods

---

## 5. Resource Bounds

| Resource | Bound |
|----------|-------|
| Max profiles | 100,000 (configurable) |
| Max values per profile | 1,000 (existing) |
| Max value length | 256 chars (existing) |
| Save interval | 60 seconds (configurable) |
| Database file | Grows with profiles, bounded by max_profiles |
| Memory | In-memory state bounded by existing limits |

---

## 6. Security Considerations

| Concern | Mitigation |
|---------|------------|
| Corrupted database | Graceful degradation — returns empty state |
| Disk I/O failure | Logged warning, detection continues |
| Path traversal | db_path validated as non-empty string |
| Schema mismatch | Schema version tracked in metadata table |
| Concurrent access | SQLite WAL mode + RLock |
| State poisoning | No external input to persistence layer |

---

## 7. Replay Behavior

- **Replay mode**: Persistence is disabled (`is_replay_mode=True`)
- **Live mode**: Persistence is enabled if configured
- **Parity**: Same detection results whether persistence is enabled or not
- **Isolation**: Replay services use isolated behavior service (no persistence)

---

## 8. Decision-Neutrality Verification

| Property | Status | Test |
|----------|--------|------|
| `Alert.severity` | Unchanged | `test_severity_unchanged_with_persistence` |
| `Alert.priority` | Unchanged | `test_priority_unchanged_with_persistence` |
| `detector_confidence` | Unchanged | `test_confidence_unchanged_with_persistence` |
| Alert fingerprint | Unchanged | `test_fingerprint_unchanged_with_persistence` |
| Deduplication | Unchanged | `test_fingerprint_unchanged_with_persistence` |
| `lifecycle_state` | Unchanged | Verified in existing tests |
| `incident_id` | Unchanged | Verified in existing tests |

---

## 9. Focused Test Count

### New Tests: 23
| Test Class | Tests |
|------------|-------|
| TestEntityBehaviorPersistence | 8 |
| TestEntityBehaviorServiceWithPersistence | 5 |
| TestPersistenceDecisionNeutrality | 4 |
| TestPersistenceConcurrency | 2 |
| TestPersistenceFailureIsolation | 2 |
| TestPersistenceBoundedness | 2 |

---

## 10. Full-Suite Result

```
1708 passed in 11.61s
```

All existing tests pass. No regressions introduced.

---

## 11. Validation Results

| Check | Result |
|-------|--------|
| `compileall` | PASS |
| `pytest -q` | 1708 passed |
| `main.py validate-config` | Configuration valid |
| `main.py health` | System HEALTHY |
| `git diff --check` | No whitespace errors |

---

## 12. Known Limitations

1. **No automatic migration** — Schema changes require manual migration
2. **No compression** — Database grows linearly with profiles
3. **No encryption** — Database file is plaintext SQLite
4. **Single-writer** — SQLite limits concurrent writes (acceptable for single-instance deployment)
5. **No replication** — Single database file, no distributed persistence

---

## 13. Recommended Next Phase

**Phase 5.1.9: Analyst Query Interface for Behavioral Context**

With persistence in place, the next logical capability is providing analysts with query interfaces to inspect behavioral state:
- List entities with their behavior profiles
- Query classification history for an entity
- Export behavioral summaries for investigation

This builds directly on the persistence layer without changing any decision logic.

---

PHASE 5.1.8 BOUNDED PERSISTENCE COMPLETE — READY FOR REVIEW

## Related Documents

- [[CURRENT_STATE]]
