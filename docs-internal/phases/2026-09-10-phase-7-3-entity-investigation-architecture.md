# Phase 7.3 — Entity Investigation: Final Implementation and Verification Report

**Date:** 2026-09-10  
**Phase:** Phase 7.3 — Entity Investigation  
**Status:** ACCEPTED / CLOSED  
**Task Type:** Implementation and Verification  

---

## 1. Task / Scope

Implemented end-to-end entity investigation capability upholding the approved Option A / partial-correlation contract:
- Explicit separation between entity identity `(entity_type, entity_id)` and canonical correlation keys
- No single entity key presented as identity
- Explicit partial correlation status (`PARTIAL` / `UNSUPPORTED`)
- Observed correlation keys dynamically resolved from actual alert data `entity_context`
- Alert lookups performed strictly per observed canonical key using existing `AlertSearchService`
- Incident lookups performed strictly per observed canonical key using existing `IncidentService`
- Entity annotation endpoints (`GET`/`POST`) using `entity:{type}:{id}` target key
- Analyst-facing frontend navigation and investigation workflow

---

## 2. Core Definitions & Separation

| Concept | Definition | Source of truth | Example |
|---|---|---|---|
| **Entity identity** | The analyst-facing `(entity_type, entity_id)` pair used to address an entity | `AnalystBehaviorQueryService` (entity_type + entity_id) | `(hostname, workstation01)` |
| **Canonical correlation key** | The deterministic grouping key computed from `Alert.entity_context` by `EntityCorrelationService._compute_entity_key()` | `app/correlation/entity_correlation_service.py:83-101` | `workstation01:*` or `workstation01:svchost.exe` |
| **Entity → alert relationship** | Resolved by scanning existing `Alert.entity_context` matching entity identity, computing canonical keys, and searching via `AlertSearchService.search(entity_key=...)` | `app/api/routes.py` + `app/services/alert_search_service.py` | `search(entity_key="workstation01:*")` |
| **Entity → incident relationship** | Resolved via `IncidentService.get_incident_for_entity(entity_key)` for each observed canonical key | `app/incident/incident_service.py:145-152` | `get_incident_for_entity("workstation01:*")` |

---

## 3. Work Performed

### Backend Implementation
1. **API Response Models (`app/api/response_models.py`)**:
   - `EntityItemResponse` / `EntityListResponse`: Represents entity identities without fake entity key fields.
   - `EntityDetailResponse`: Exposes `observed_correlation_keys` (set of observed keys), `correlation_status`, `correlation_note`, `behavior`, `alerts` (grouped by observed key), `annotations`, `incidents`, `incident_status`, and `incident_note`.
   - `AnnotationCreateRequest` / `AnnotationResponse`: Models for entity annotation GET/POST endpoints.

2. **API Routes (`app/api/routes.py`)**:
   - `GET /api/v1/entities`: Returns deduplicated entity summaries with `has_correlation_support` flags (`hostname`, `dst_ip`, `process` → `true`; `src_ip`, `username` → `false`).
   - `GET /api/v1/entities/{entity_type}/{entity_id}`: Resolves candidate alerts by matching `entity_context`, derives actual observed canonical keys via `EntityCorrelationService`, queries alerts via `AlertSearchService`, maps incidents via `IncidentService`, and fetches behavior & annotations.
   - `GET /api/v1/entities/{entity_type}/{entity_id}/annotations`: Returns annotations for `entity:{entity_type}:{entity_id}` target.
   - `POST /api/v1/entities/{entity_type}/{entity_id}/annotations`: Creates append-only annotation for `entity:{entity_type}:{entity_id}` target.

### Frontend Implementation
1. **API Client & Hooks (`frontend/src/lib/api.ts`, `frontend/src/hooks/useQueries.ts`, `frontend/src/types/api.ts`)**:
   - Added TypeScript interfaces for entity list, detail, and annotation requests/responses.
   - Added `api.entities`, `api.entityDetail`, `api.entityAnnotations`, `api.createEntityAnnotation`.
   - Added React Query hooks `useEntities` and `useEntityDetail`.

2. **UI & Navigation (`frontend/src/components/Layout.tsx`, `frontend/src/pages/EntitiesPage.tsx`)**:
   - Added "Entities" link to main sidebar navigation.
   - Implemented `EntitiesPage`: Table of observed entities with maturity, observation counts, correlation support badges, and investigation links.
   - Implemented `EntityDetailPage`: Sections for 1. Entity Identity, 2. Correlation Status, 3. Behavioral Baseline Profiles, 4. Related Alerts (grouped per observed key), 5. Associated Incidents, 6. Analyst Annotations + Add Annotation Form.

---

## 4. Files Changed

- `app/api/response_models.py`: Added response models for entity list, entity detail, and annotations.
- `app/api/routes.py`: Implemented `/entities`, `/entities/{type}/{id}`, `/entities/{type}/{id}/annotations` endpoints.
- `frontend/src/types/api.ts`: Added TypeScript interfaces for entity endpoints.
- `frontend/src/lib/api.ts`: Added API client methods for entity endpoints.
- `frontend/src/hooks/useQueries.ts`: Added `useEntities` and `useEntityDetail` hooks.
- `frontend/src/components/Layout.tsx`: Added Entities item to sidebar navigation.
- `frontend/src/pages/EntitiesPage.tsx`: Implemented entity list and detail pages.
- `frontend/src/pages/EntitiesPage.test.tsx`: Added frontend tests for entity list and detail pages.
- `frontend/src/App.test.tsx`: Updated frontend shell mocks for entity routes.
- `tests/test_phase73_entity_investigation.py`: Added 36 backend tests.
- `docs-internal/2026-09-10-phase-7-3-entity-investigation-architecture.md`: Updated to reflect final implementation.

---

## 5. Tests & Verification Run

- `compileall`: `.venv/bin/python -m compileall -q app tests main.py` → OK (0 errors)
- Focused Phase 7.3 Tests: `.venv/bin/pytest tests/test_phase73_entity_investigation.py -q` → 36 passed
- API Tests: `.venv/bin/pytest tests/test_api.py -q` → 44 passed
- Full Pytest Suite: `.venv/bin/pytest -q` → 2366 passed
- Frontend Vitest Suite: `npx vitest run` → 34 passed (3 test files)
- Frontend TypeScript Check: `npx tsc --noEmit` → Passed
- Config Validation: `main.py validate-config` → Configuration valid
- System Health: `main.py health` → HEALTHY
- Git Diff Check: `git diff --check` → OK (0 whitespace errors)

---

## 6. Failures / Warnings

- Starlette deprecation warnings in test logs (expected for current testclient setup).

---

## 7. Remaining Risks / Issues

- `src_ip` and `username` entities do not have correlation capabilities by design under the host-centric correlation model.
- Hostname and destination IP alert views are partial per observed key; complete retrieval across all possible key forms requires multiple queries.

---

## 8. Final Verdict

**ACCEPTED / CLOSED — Phase 7.3**

## Related Documents

- [[Architecture]]
- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
