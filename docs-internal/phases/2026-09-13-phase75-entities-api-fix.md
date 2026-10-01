# Phase 7.5 Entities API Runtime Fix

## Task/Scope
Fix the Entities page runtime failure where the frontend showed "The Threat Hunter APIs are currently unavailable" despite the backend being healthy. The `/api/v1/entities` endpoint was returning HTTP 503.

## Root Cause
In `app/core/application.py`, `AnalystBehaviorQueryService` was instantiated but never registered in the `ServiceContainer` DI container. The `/api/v1/entities` route checks `container.is_registered(AnalystBehaviorQueryService)` and raises 503 when it is not present.

## Work Performed
1. **Fixed DI registration** in `app/core/application.py`:
   - Added `self._container.register_singleton(AnalystBehaviorQueryService, lambda: analyst_behavior_service)` after the existing `InvestigationContextService` registration block.

2. **Added regression test** in `tests/test_api.py`:
   - `test_entities_endpoint_returns_200_when_behavior_service_registered` — verifies `/api/v1/entities` returns 200 when the service is properly registered.

3. **Verified live endpoint**: `curl http://127.0.0.1:8080/api/v1/entities` now returns `{"entities":[],"total_count":0}` with HTTP 200.

## Files Changed
- `app/core/application.py` — added DI registration for `AnalystBehaviorQueryService`
- `tests/test_api.py` — new regression test

## Tests/Checks Run
- `.venv/bin/pytest tests/test_api.py` → PASS
- `.venv/bin/pytest -q` → **2436 passed, 4 warnings** (was 2435 before fix)
- Frontend vitest → **52 passed**
- Frontend build → SUCCESS
- `.venv/bin/python main.py validate-config` → PASS
- `.venv/bin/python main.py health` → HEALTHY
- E2E: `./scripts/start` → Backend healthy, `/api/v1/entities` → 200 OK, Frontend loads on :5173
- `git diff --check` → PASS

## Failures/Warnings
- 4 warnings (all pre-existing `RuntimeWarning: coroutine was never awaited` from mock-based tests)

## Remaining Risks/Issues
None.

## Final Verdict
ACCEPTED / CLOSED

## Code Modification Status
Application code modified: yes (1 production file — `app/core/application.py`; 1 test file).

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
- [[2026-09-10-phase-7-3-entity-investigation-architecture]]
