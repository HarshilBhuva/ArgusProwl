# One-Command Local Startup Report

## Task/Scope
Implement a single entry point (`./scripts/start`) to orchestrate the local development environment (Backend API + Frontend Dashboard).

## Work Performed
- Rewrote `scripts/start` to:
    - Enforce the `.venv` existence check.
    - Launch the backend via `scripts/server`.
    - Perform a real HTTP readiness probe against `http://127.0.0.1:8080/api/v1/health` before starting the frontend.
    - Launch the Vite frontend on port 5173.
    - Probe the frontend URL for readiness.
    - Track `BACKEND_PID` and `FRONTEND_PID` and implement a `cleanup` function to kill only these processes on SIGINT/SIGTERM, replacing the broad `kill 0`.
    - Avoid binding to `0.0.0.0`.
- Created `tests/test_start_script.py` using source-inspection and isolated subprocesses to verify the script's contract without launching long-lived processes.

## Files Changed
- `scripts/start`
- `tests/test_start_script.py`

## Tests/Checks Run
- `.venv/bin/pytest tests/test_start_script.py`: PASS
- `.venv/bin/python -m compileall app tests main.py`: PASS
- `.venv/bin/python main.py validate-config`: PASS
- `.venv/bin/python main.py health`: PASS
- `git diff --check`: PASS

## Failures/Warnings
None.

## Remaining Risks/Issues
None.

## Final Verdict
ACCEPTED / CLOSED

## Code Modification Status
Application code not modified (infrastructure scripts only).

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-phase75-rules-api-contract]]
- [[2026-09-10-phase-7-3-entity-investigation-architecture]]
