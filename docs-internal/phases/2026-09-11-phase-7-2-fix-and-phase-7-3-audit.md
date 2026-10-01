# Phase 7.2 Regression Fix & Phase 7.3 Investigation Audit Report

**Date:** 2026-09-11  
**Phase:** Phase 7.2 (Lifecycle Durability) & Phase 7.3 (Entity Investigation)  
**Status:** ACCEPTED / CLOSED  
**Task Type:** Bug Fix, Regression Hardening, Architecture Verification  

---

## 1. Task / Scope

1. **Phase 7.2 Lifecycle Regression Fix**:
   - Restore persist-first lifecycle semantics: `request -> locate alert -> validate transition -> persist update -> mutate queue -> HTTP 200`.
   - On persistence failure or exception, return HTTP 503 and leave the queue in its original un-mutated state.
   - When persistence is disabled, preserve queue-only mutation and return HTTP 200 on valid transitions.
   - Validate lifecycle transitions prior to mutation or persistence.

2. **Phase 7.3 Entity Investigation Audit**:
   - Audit implementation against the approved contract: entity identity = `(entity_type, entity_id)`.
   - Confirm canonical correlation key is not conflated with entity identity.
   - Confirm observed correlation keys are dynamically derived from actual matching alert `entity_context`.
   - Verify multi-key correlation for hostname and dst_ip, host-context requirement for process, and unsupported correlation for src_ip/username.
   - Verify candidate-alert discovery operates within existing bounded queue/persistence layers.
   - Verify alert grouping, incident mapping, and annotation targets (`entity:{type}:{id}`).
   - Verify frontend components, routing, and test suite.

3. **Final Hardening (This Task)**:
   - Correct durability contract documentation: remove false "transactional/atomic" claims.
   - Document the narrow post-persistence/pre-queue-mutation crash window.
   - Add regression test for persistence-success-but-queue-failure scenario.
   - Update audit report to accurately distinguish implemented vs. documented behavior.

---

## 2. Work Performed

### Backend
- **`app/api/routes.py`**:
  - Refactored `acknowledge_alert` and `close_alert` to execute `transition_lifecycle` validation first.
  - Wrapped `alert_persistence.update_lifecycle` in try/except ensuring persistence failure/exception raises HTTP 503 before any queue mutation.
  - Applied queue mutation (`alert_manager.acknowledge_alert` / `close_alert`) only after persistence succeeds.
  - Verified Phase 7.3 routes (`/entities`, `/entities/{type}/{id}`, `/entities/{type}/{id}/annotations`).

- **`tests/test_phase72_alert_investigation.py`**:
  - Added regression tests verifying that persistence exceptions return HTTP 503 without mutating the queue.
  - Added regression tests verifying that invalid transitions do not call persistence or mutate the queue.
  - Verified all 25 Phase 7.2 tests pass.

- **`tests/test_phase73_entity_investigation.py`**:
  - Verified all 36 Phase 7.3 tests pass covering list, detail, observed keys, unsupported types, annotations, incidents, and contract invariants.

### Frontend
- **`frontend/src/pages/EntitiesPage.test.tsx`**:
  - Fixed TypeScript mock casting for `createEntityAnnotation` to pass `tsc -b`.
  - Verified 34 Vitest tests pass across 3 test suites.
  - Verified production build `npm run build` succeeds.

### Documentation Corrections (This Task)
- **`docs-internal/2026-09-10-phase72-lifecycle-durability.md`**:
  - Replaced "transactional semantics" and "atomic" claims with "persist-first lifecycle ordering".
  - Added explicit crash-window table showing all failure points.
  - Added "Known Architectural Limitation" section documenting the narrow post-persistence/pre-queue-mutation window.

- **`docs-internal/2026-09-11-phase-7-2-fix-and-phase-7-3-audit.md`** (this file):
  - Updated to reflect final hardening actions and accurate risk documentation.

---

## 3. Files Changed

### Application Code (Phase 7.2 implementation, unchanged in this task)
1. `app/api/routes.py` — Restored persist-first lifecycle mutation ordering with 503 on persistence error.
2. `tests/test_phase72_alert_investigation.py` — Added regression tests for persistence exception and invalid transition pre-validation.
3. `frontend/src/pages/EntitiesPage.test.tsx` — Fixed type assertion for mocked API calls.

### Documentation (This task)
4. `docs-internal/2026-09-10-phase72-lifecycle-durability.md` — Corrected durability contract: removed false atomic/transactional claims, added crash-window table and architectural limitation section.
5. `docs-internal/2026-09-11-phase-7-2-fix-and-phase-7-3-audit.md` — Updated audit report with accurate risk documentation.

---

## 4. Tests and Verification Run

| Command | Outcome |
|---|---|
| `.venv/bin/python -m pytest tests/test_phase72_alert_investigation.py -v` | 25 passed |
| `.venv/bin/pytest tests/test_phase73_entity_investigation.py -v` | 36 passed |
| `.venv/bin/python -m pytest -q` | 2368 passed |
| `.venv/bin/python -m compileall -q app tests main.py` | OK (0 errors) |
| `.venv/bin/python main.py validate-config` | Configuration valid |
| `.venv/bin/python main.py health` | Overall Status: HEALTHY |
| `cd frontend && npx tsc --noEmit` | Passed (0 errors) |
| `cd frontend && npx vitest run` | 34 passed (3 test files) |
| `cd frontend && npm run build` | Built successfully (`dist/` generated) |
| `git diff --check` | OK (0 whitespace errors) |

---

## 5. Failures / Warnings

- Starlette deprecation warnings in test logs (expected for current testclient version).

---

## 6. Remaining Risks / Issues

**Known Architectural Limitation**:

There is a narrow post-persistence/pre-queue-mutation crash or exception window because persistence and the in-memory queue are separate state stores. Persist-first ordering guarantees that persistence failures do not mutate the queue, but it does not provide atomicity across both stores.

| Failure Point | Persisted State | Queue State | Expected Consequence |
|---|---|---|---|
| Before validation | old | old | no mutation |
| Validation failure | old | old | request rejected |
| Persistence failure | old | old | HTTP 503 |
| Persistence succeeds, before queue mutation | new | old | temporary in-process divergence |
| Queue mutation succeeds | new | new | success |
| Process crashes after persistence but before queue mutation | new | lost/restarted | persisted state recovered on restart |

This is a known architectural limitation, not a Phase 7.2 blocker. Persistence remains the durable source of truth.

---

## 7. Code Modification Status

Application and test code was modified in `app/api/routes.py`, `tests/test_phase72_alert_investigation.py`, and `frontend/src/pages/EntitiesPage.test.tsx` during the original Phase 7.2 implementation.

This final hardening task modified **only** documentation files:
- `docs-internal/2026-09-10-phase72-lifecycle-durability.md`
- `docs-internal/2026-09-11-phase-7-2-fix-and-phase-7-3-audit.md`

No Phase 7.3 implementation files were modified.

---

## 8. Final Verdict

**ACCEPTED / CLOSED**

## Related Documents

- [[2026-09-10-phase72-lifecycle-durability]]
- [[Architecture]]
- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
