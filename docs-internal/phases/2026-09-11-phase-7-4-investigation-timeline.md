# Phase 7.4 — Investigation Timeline — Architecture, Implementation, Testing & Closure Report

**Date:** 2026-09-11  
**Phase:** Phase 7.4 — Investigation Timeline  
**Status:** ACCEPTED / CLOSED  
**Task Type:** Implementation & Verification  

---

## 1. Task / Scope

Implemented Phase 7.4 — Investigation Timeline end-to-end:
- Created bounded, immutable timeline item data model `TimelineItem` (`app/models/timeline_item.py`) with support for `ALERT`, `INCIDENT`, `ANNOTATION`, and `BEHAVIOR` source types.
- Created `InvestigationTimelineService` (`app/services/investigation_timeline_service.py`) for assembling a deterministic, read-only chronological projection of entity evidence.
- Created API response models `TimelineItemResponse` and `TimelineResponse` (`app/api/response_models.py`).
- Added API endpoint `GET /api/v1/entities/{entity_type}/{entity_id}/timeline` (`app/api/routes.py`).
- Registered `InvestigationTimelineService` in DI container (`app/core/application.py`).
- Updated frontend API client and types (`frontend/src/types/api.ts`, `frontend/src/lib/api.ts`, `frontend/src/hooks/useQueries.ts`).
- Added Timeline tab section to `EntitiesPage.tsx` with filter buttons, correlation status notices, truncation warnings, and visual timeline cards.
- Added comprehensive unit, integration, and API test coverage (`tests/test_phase74_timeline.py`).

---

## 2. Architecture Decision & Invariants

| Invariant | Description | Source of Truth |
|---|---|---|
| **Projection Only** | Timeline is an analyst-facing read-only view; it does NOT store events, correlate alerts, detect threats, or mutate source state | `app/services/investigation_timeline_service.py` |
| **Deterministic Ordering** | Primary order is `timestamp DESC`, tie-broken by `item_type`, `source_id`, and `timeline_item_id` | `InvestigationTimelineService._sort_key()` |
| **Deduplication** | Alerts are deduplicated by `alert_id` across multiple observed canonical correlation keys | `InvestigationTimelineService._collect_alert_items()` |
| **Source Timestamps** | Alerts: `created_at`; Incidents: `created_at`; Annotations: `created_at`; Behavior: `last_seen` (only when temporally defensible) | `InvestigationTimelineService` collectors |
| **Entity Identity vs Keys** | `(entity_type, entity_id)` identity is preserved; alerts and incidents are resolved via observed canonical correlation keys | `EntityCorrelationService` + `AlertSearchService` |
| **Bounded Execution** | Bounded output with `limit` parameter capped at 100 items; explicit `truncated` flag | `TimelineResponse.truncated` |

---

## 3. Timestamp & Evidence Contract

- **Alerts (`ALERT`)**: Authoritative alert timestamp `Alert.created_at` in UTC. Metadata exposes `source` and `rule_id`.
- **Incidents (`INCIDENT`)**: Incident creation timestamp `Incident.created_at` in UTC. Only included when reliable timestamp exists.
- **Annotations (`ANNOTATION`)**: Authoritative creation timestamp `AnalystAnnotation.created_at` in UTC. Target key format: `entity:{type}:{id}`.
- **Behavior (`BEHAVIOR`)**: Most recent observation timestamp `profile.last_seen` in UTC. Only included when temporally defensible (`first_seen` and `last_seen` exist).

---

## 4. Files Changed

### Backend Application Code
- `app/models/timeline_item.py` (NEW): Bounded immutable timeline item dataclass and item type enum.
- `app/services/investigation_timeline_service.py` (NEW): Read-only service aggregating timeline evidence.
- `app/api/response_models.py`: Added `TimelineItemResponse` and `TimelineResponse` Pydantic models.
- `app/api/routes.py`: Added `GET /api/v1/entities/{entity_type}/{entity_id}/timeline` endpoint.
- `app/core/application.py`: Registered `InvestigationTimelineService` in DI container.

### Frontend Application Code
- `frontend/src/types/api.ts`: Added `TimelineItem` and `TimelineResponse` interfaces.
- `frontend/src/lib/api.ts`: Added `api.entityTimeline` API client method.
- `frontend/src/hooks/useQueries.ts`: Added `useEntityTimeline` React Query hook and query key.
- `frontend/src/pages/EntitiesPage.tsx`: Added Investigation Timeline card with type filters, timeline nodes, and alert navigation.

### Test Suites
- `tests/test_phase74_timeline.py` (NEW): 30 focused backend unit and API tests.
- `tests/test_phase73_entity_investigation.py`: Added `timeline_service` fixture.
- `frontend/src/App.test.tsx`: Updated mock for `useEntityTimeline`.
- `frontend/src/pages/EntitiesPage.test.tsx`: Updated mock for `useEntityTimeline`.

---

## 5. Tests & Verification Run

- `compileall`: `.venv/bin/python -m compileall -q app tests main.py` → OK (0 errors)
- Focused Phase 7.4 Tests: `.venv/bin/pytest tests/test_phase74_timeline.py -q` → 30 passed
- Phase 7.3 & API Tests: `.venv/bin/pytest tests/test_phase73_entity_investigation.py tests/test_api.py -q` → 80 passed
- Full Pytest Suite: `.venv/bin/pytest -q` → 2398 passed
- Frontend Vitest Suite: `npx vitest run` → 34 passed (3 test files)
- Frontend TypeScript Check: `npx tsc --noEmit` → Passed
- Frontend Production Build: `npm run build` → Built in 621ms (`dist/index.html`)
- Config Validation: `main.py validate-config` → Configuration valid
- System Health: `main.py health` → HEALTHY
- Git Diff Check: `git diff --check` → OK (0 whitespace errors)

---

## 6. Failures / Warnings

- Starlette deprecation warnings in test logs (expected for current testclient setup).

---

## 7. Remaining Risks / Issues

- In-memory alert queue / incident eviction bounds apply to timeline evidence retrieval (by design under bounded storage policy).

---

## 8. Final Verdict

**ACCEPTED / CLOSED — Phase 7.4**

## Related Documents

- [[Architecture]]
- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
