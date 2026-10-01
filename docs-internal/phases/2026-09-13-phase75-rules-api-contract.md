# Phase 7.5 Rules API Runtime Contract Fix

## Task/Scope
Fix a crash in `/api/v1/rules` endpoint where detectors lacked required attributes (`confidence`, `description`, `version`) expected by the API, causing 500 Internal Server Error.

## Work Performed
1. **Fixed `EventCountCorrelationDetector`** in `app/detection/detectors/event_count_correlation.py`:
   - Added missing `@property def confidence(self) -> float` returning `self._confidence`

2. **Fixed `EntityBehaviorDetector`** in `app/behavior/entity_behavior_detector.py`:
   - Added missing `@property def confidence(self) -> float` returning `self._confidence`
   - Added missing `@property def description(self) -> str` returning a description string
   - Added missing `@property def version(self) -> int` returning `self._version`

3. **Added regression test** in `tests/test_rules_api_contract.py`:
   - `test_detectors_expose_required_api_attributes` — verifies both detectors expose `name`, `description`, `confidence`, `version`, and `is_enabled`

4. **Verified live endpoint**: `curl http://127.0.0.1:8080/api/v1/rules` now returns all 10 rules with correct fields.

## Files Changed
- `app/detection/detectors/event_count_correlation.py` — added `confidence` property
- `app/behavior/entity_behavior_detector.py` — added `confidence`, `description`, `version` properties
- `tests/test_rules_api_contract.py` — new regression test

## Tests/Checks Run
- `.venv/bin/pytest tests/test_rules_api_contract.py` → **1 passed**
- `.venv/bin/pytest -q` → **2435 passed, 4 warnings**
- `.venv/bin/python -m compileall -q app tests main.py` → PASS
- `.venv/bin/python main.py validate-config` → Configuration valid
- `.venv/bin/python main.py health` → HEALTHY
- `curl http://127.0.0.1:8080/api/v1/rules` → 200 OK, all 10 rules returned
- `git diff --check` → PASS (no trailing whitespace)

## Failures/Warnings
- 4 warnings (all pre-existing `RuntimeWarning: coroutine was never awaited` from mock-based tests)

## Remaining Risks/Issues
None.

## Final Verdict
ACCEPTED / CLOSED

## Code Modification Status
Application code modified: yes (2 production detector files; 1 new regression test).

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-10-phase-7-3-entity-investigation-architecture]]
