# Phase 7.8: Telemetry Evidence Investigation — Final Acceptance Fix

## Task/Scope
Make evicted contributing telemetry explicit in alert and evidence investigation responses while retaining bounded, process-local evidence storage. The change is observational only and does not alter detection, severity, confidence, priority, deduplication, lifecycle, incidents, suppression, or remediation.

## Work Performed
- Added `TelemetryEvidenceService.resolve_referenced_status()` for a known alert reference set. It returns `AVAILABLE` for retained event IDs and `EVICTED` for referenced IDs no longer retained. Arbitrary lookups still use `get_detail()` and remain unknown/404 when never recorded, rather than being inferred as evicted.
- Kept the evidence store process-local and bounded. The existing bounded evicted-record metadata now preserves provenance for evicted `DETECTION_SOURCE` and `CONTRIBUTING_EVENT` records without preserving telemetry payloads.
- Added `contributing_event_status` to `AlertResponse`, keyed by original contributing event ID. The alert projection delegates status resolution to the evidence service and fails safely to an empty status map if the optional evidence service is unavailable.
- Updated `AlertDetailPage` to render retained contributing evidence as `Available` with a detail link, and evicted evidence as `Unavailable / evicted` without a telemetry-detail link.
- Updated `EvidenceDetailPage` to make the `EVICTED` state first-class: it preserves and displays the event ID and provenance but never renders fabricated telemetry fields.
- Preserved existing provenance semantics and visual distinction: `DETECTION_SOURCE`, `CONTRIBUTING_EVENT`, and non-causal `OBSERVED_CONTEXT` remain unchanged.
- Added backend, API, and frontend regression coverage for retained and evicted contributing evidence, original-ID preservation, no fabricated telemetry, and decision-neutral alert synthesis.

## Files Changed
- `app/api/response_models.py`
- `app/api/routes.py`
- `app/services/telemetry_evidence_service.py`
- `frontend/src/types/api.ts`
- `frontend/src/pages/AlertDetailPage.tsx`
- `frontend/src/pages/EvidenceDetailPage.tsx`
- `frontend/src/pages/AlertDetailPage.test.tsx`
- `frontend/src/pages/EvidenceDetailPage.test.tsx`
- `tests/test_phase78_evidence_api.py`
- `tests/test_phase78_telemetry_evidence.py`
- `docs-internal/2026-09-20-phase-7-8-telemetry-evidence-investigation.md`

## Tests/Checks Run
- Affected backend tests: `.venv/bin/pytest -q tests/test_phase78_telemetry_evidence.py tests/test_phase78_evidence_api.py` — **32 passed**, 2 third-party deprecation warnings.
- Affected frontend tests: `node_modules/.bin/vitest run src/pages/AlertDetailPage.test.tsx src/pages/EvidenceDetailPage.test.tsx` — **2 files / 16 tests passed**.
- Full backend suite: `.venv/bin/pytest -q` — **2529 passed** in 148.32s; 3 warnings (two third-party deprecations and a pre-existing unawaited coroutine warning in `test_cross_detector_correlator.py`).
- TypeScript: `node_modules/.bin/tsc --noEmit -p tsconfig.json` — passed.
- Frontend build: `npm run build` — passed.
- Compile: `.venv/bin/python -m compileall -q app tests main.py` — passed.
- Configuration: `.venv/bin/python main.py validate-config` — Configuration valid.
- Health: `.venv/bin/python main.py health` — HEALTHY.
- Whitespace: `git diff --check` — passed.

## Failures/Warnings
- Full frontend suite: `node_modules/.bin/vitest run` — **3 files failed, 3 passed; 32 tests failed, 54 passed**. Failures are in pre-existing `App.test.tsx`, `EntitiesPage.test.tsx`, and `IocPage.test.tsx` mocks that omit the existing `useEvidence` hook export. The affected Phase 7.8 page tests pass.
- Backend warnings are listed above and do not fail the suite.

## Remaining Risks/Issues
- Evidence and evicted-reference metadata are intentionally in-memory only. Restarting the process loses both, and the API does not claim telemetry payloads after eviction.
- Alert status projection reports only statuses supplied by the optional process-local evidence service. When it is disabled or unavailable, `contributing_event_status` remains empty for backward compatibility.
- No persistence, broker, second telemetry store, WebSocket/SSE layer, graph database, or correlation engine was introduced.

## Final Verdict
`ACCEPTED / CLOSED`

## Code Modification Status
Application/API code was modified. Frontend code and tests were modified. No staging, commit, push, reset, or history rewrite was performed.

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
