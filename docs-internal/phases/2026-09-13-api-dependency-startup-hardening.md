# API Dependency & Startup Hardening Report

## Task/Scope
Fixed the critical bug where the application claimed the API server had started on `127.0.0.1:8080` even when binding failed (e.g., port conflicts, missing dependencies), resulting in `ECONNREFUSED` for the frontend. Also verified the project's authoritative runtime dependency contract against `pyproject.toml`.

## Work Performed
1. **Root cause analysis**: Identified that `_start_api_server` in `app/core/application.py` logged "API server started" immediately after spawning a daemon thread, without waiting for uvicorn to actually bind.
2. **Synchronization fix**: Added `threading.Event` (`_api_startup_event`) and `_api_startup_error` to synchronize the daemon thread with the main application thread. The main thread now waits up to 5 seconds for the API thread to either bind successfully or report a crash before logging success.
3. **Dependency contract verification**: Confirmed via `tests/test_api_startup.py` that `fastapi` and `uvicorn` are declared as runtime dependencies (not dev/optional) in `pyproject.toml`.
4. **Regression tests**: Added 12 focused tests covering startup success/failure, disabled API behavior, and dependency contract validation.

## Files Changed
- `app/core/application.py` — Added startup event synchronization; `_start_api_server` now waits for API thread readiness; `_run_api_server` captures exceptions and signals the event.
- `tests/test_api_startup.py` — New test suite (12 tests) verifying dependency contract, startup lifecycle, and disabled-API behavior.

## Tests/Checks Run
| Command | Result |
|---------|--------|
| `pytest tests/test_api_startup.py -q` | 12 passed |
| `pytest -q` (full suite) | 2415 passed |
| `python -m compileall -q app tests main.py` | Clean |
| `python main.py validate-config` | Configuration valid |
| `python main.py health` | HEALTHY (API server started on http://127.0.0.1:8080) |
| `git diff --check` | Clean |

## Failures/Warnings
- One `PytestUnhandledThreadExceptionWarning` in `test_application_api_startup_failure_not_reported_as_success` — expected; the daemon thread raises the simulated RuntimeError to test the failure path. The main thread correctly intercepts it and does not log success.

## Remaining Risks/Issues
- None identified. All 2415 tests pass, all pre-completion checks pass, and the API server correctly reports startup status.

## Final Verdict: ACCEPTED

## Code Modification Status
Application code was modified (`app/core/application.py`).

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
