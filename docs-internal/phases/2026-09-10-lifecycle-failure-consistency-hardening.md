# Phase 7.2 — Lifecycle Failure Consistency Hardening

**Date:** 2026-09-10
**Status:** CLOSED

## Task/Scope

Resolve the lifecycle consistency issue in the alert investigation API: when persistence fails after a successful in-memory queue mutation, the HTTP request returns 503 but the queue is left in an inconsistent state with no explanation.

## Changes Made

### Root Cause

In `app/api/routes.py`, `acknowledge_alert` and `close_alert` performed:

1. **Queue mutation first** (`alert_manager.acknowledge_alert` / `.close_alert`)
2. **Persistence attempt second** (`alert_persistence.update_lifecycle`)
3. If persistence failed → return 503, but the queue was already mutated

Additionally, `LifecycleActionResponse.persistence_status` was always `None` (hardcoded in both routes), making the field meaningless.

### Fix Applied

**Persist-first semantics** with a validation dry-run:

1. Validate the transition with `transition_lifecycle(existing_alert, target_state)` — raises `ValueError` for invalid transitions (e.g. CLOSED → CLOSED) before touching anything
2. Persist the new lifecycle state to SQLite
3. If persistence fails → return 503, **queue is untouched**
4. If persistence succeeds → mutate the queue
5. Remove `persistence_status` from the response model (always None, no meaningful information)

### Final Lifecycle Ordering

```
dry-run validate → persist → update queue → HTTP response
```

### Failure Semantics

| Scenario | Queue State | Persistence State | HTTP Response |
|---|---|---|---|
| Persistence succeeds | Updated to new state | Updated to new state | 200 OK |
| Persistence fails | **Unchanged** (original state) | Unchanged | 503 |
| Invalid transition | Unchanged | Unchanged | 500 |
| Queue-only (no persistence) | Updated to new state | N/A | 200 OK |
| Restart after persistence success | Queue rebuilt from persistence | New state | GET returns new state |

## Files Changed

| File | Change |
|---|---|
| `app/api/routes.py` | Swap order: validate → persist → queue; remove `persistence_status` from responses; remove unused local var |
| `app/api/response_models.py` | Remove `persistence_status` field from `LifecycleActionResponse` |
| `frontend/src/types/api.ts` | Remove `persistence_status` from `LifecycleActionResponse` interface |
| `tests/test_phase72_alert_investigation.py` | Remove stale `persistence_status` assertions; add 5 new tests for persist-first semantics; add 2 restart-recovery tests |

## Tests Added

- `test_persistence_failure_queue_unchanged` — queue remains OPEN after failed persistence
- `test_get_after_persistence_failure_returns_original_state` — immediate GET after failure returns OPEN
- `test_persistence_success_then_queue_update` — both queue and persistence reflect ACKNOWLEDGED
- `test_persistence_failure_close_returns_503` — close with persistence failure leaves queue at OPEN
- `test_restart_recovery_finds_persisted_state` — after clearing queue, GET via persistence returns ACKNOWLEDGED
- `test_restart_recovery_close_persisted_state` — same for CLOSED state

## Checks Run

```
.venv/bin/pytest -q tests/test_phase72_alert_investigation.py
  → 23 passed

.venv/bin/pytest -q tests/test_phase72_alert_investigation.py tests/test_phase54_alert_persistence.py tests/test_api.py
  → 151 passed

.venv/bin/python -m compileall -q app tests main.py
  → OK

.venv/bin/python main.py health
  → HEALTHY

.venv/bin/python main.py validate-config
  → Configuration valid

git diff --check
  → no whitespace errors
```

## Code Modification Status

Application code was modified in:
- `app/api/routes.py` (lifecycle ordering + remove unused var)
- `app/api/response_models.py` (remove field)
- `frontend/src/types/api.ts` (remove field)
- `tests/test_phase72_alert_investigation.py` (add tests, remove stale assertions)

## Remaining Risks / Issues

None. The persist-first ordering is deterministic: if persistence fails, the queue is never touched. If persistence succeeds and the queue update fails (extremely unlikely in-memory), the persisted state is the source of truth and can be recovered on restart via the persistence fallback in `GET /alerts/{id}`.

## Final Verdict

**CLOSED** — the consistency issue is genuinely resolved. The lifecycle ordering is deterministic, `persistence_status` is removed from the API contract, and all targeted tests pass.

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
