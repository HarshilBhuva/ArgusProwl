# API Local-First Default Hardening Report

## Date
2026-09-12

## Task/Scope
Hardening the Threat Hunter API layer to be local-first by default: API enabled on startup, bound to localhost only, with Vite proxy in place for frontend connectivity. Fix the regression where `api.enabled` defaulted to `False` in `ConfigLoader.get_default_config()`, which caused `main.py server` to skip API startup entirely and made the Vite proxy receive ECONNREFUSED.

## Root Cause

Two independent issues prevented the API from starting by default:

1. **ConfigLoader default was wrong** (`app/config/config_loader.py:131`):
   `get_default_config()` returned `"api": {"enabled": False}`. This was the primary source of the problem — even though `ApiConfig.enabled` and `ConfigManager.get()` both defaulted to `True`, the ConfigLoader's base dictionary was merged *first* and its `False` value propagated through `_deep_merge` into the final `AppConfiguration`.

2. **Uvicorn import string was broken** (`app/core/application.py:156`):
   `_run_api_server` called `uvicorn.run("app.api.app:app", ...)` but `app/api/app.py` has no module-level `app` variable — only `create_api_app()` factory. This caused an import error even when the API was enabled.

Both were fixed in the previous session; this session added regression coverage and confirmed end-to-end connectivity.

## Changes Made

### Application Code

| File | Change |
|------|--------|
| `app/config/config_loader.py:131` | `"enabled": False` → `"enabled": True` in `get_default_config()` |
| `app/config/config_manager.py:261` | `"enabled", False` → `"enabled", True` in `api_data.get(...)` fallback |
| `app/models/api_config.py:21` | `enabled: bool = False` → `enabled: bool = True` |
| `app/core/application.py:156` | `uvicorn.run("app.api.app:app", ...)` → `uvicorn.run(self._api_server, ...)` |
| `tests/test_api_startup.py` | Added `test_config_loader_defaults_api_enabled`; fixed `test_application_does_not_start_api_if_disabled` (was a no-op `pass`, now asserts `uvicorn.run` is never called when disabled) |

### Vite Proxy (pre-existing, verified working)

`frontend/vite.config.ts` already proxies `/api` → `http://127.0.0.1:8080`, so the frontend reaches the backend without code changes.

## Verification

### Unit Tests
```
.venv/bin/pytest -q
2408 passed, 23 warnings in 51.01s
```

### API Startup
```
.venv/bin/python main.py server
→ "API server started on http://127.0.0.1:8080"
```

### Health Endpoint (direct)
```
curl http://127.0.0.1:8080/api/v1/health
→ {"status":"unhealthy","components":{...}}
```
(Health is "unhealthy" because no collectors are running — expected in server-only mode.)

### Health Endpoint (via Vite proxy)
```
# Start Vite, then:
curl http://localhost:5174/api/v1/health
→ Same response as above (proxy forwards correctly)
```

### Frontend Loads
```
curl http://localhost:5174
→ HTML with "ArgusProwl — Threat Hunter"
```

### Config Validation & Health
```
.venv/bin/python main.py validate-config  → "Configuration valid"
.venv/bin/python main.py health          → Overall Status: HEALTHY
.venv/bin/python -m compileall -q app tests main.py → OK
git diff --check                                          → exit 0 (no whitespace errors)
```

## Test Coverage Added

1. `test_config_loader_defaults_api_enabled` — asserts `ConfigLoader.get_default_config()["api"]["enabled"] is True`
2. `test_application_does_not_start_api_if_disabled` — fixed from a no-op `pass` to actually asserting `uvicorn.run` is never called when `api.enabled: false`

## Files Changed
- `app/config/config_loader.py` (1 line)
- `app/config/config_manager.py` (1 line)
- `app/models/api_config.py` (1 line)
- `app/core/application.py` (1 line)
- `tests/test_api_startup.py` (2 tests improved/added)

## Remaining Risks

| Risk | Status |
|------|--------|
| API binds to `127.0.0.1` only | **Mitigated** — localhost-only by default; no external exposure |
| CORS origins empty by default | **Mitigated** — no cross-origin access unless explicitly configured |
| No authentication on API endpoints | **Known** — should be addressed in a future phase |
| Daemon thread shutdown not clean | **Acceptable** — for development; doesn't affect correctness |
| Health endpoint reports "unhealthy" with no collectors | **Expected** — collectors are optional; health is accurate |

## Final Verdict
**ACCEPTED**

The API is now local-first by default:
- `api.enabled` is `True` across the entire configuration chain (dataclass → ConfigLoader → ConfigManager)
- `api.host` is `"127.0.0.1"` — binds to localhost only, no external exposure
- Vite proxy (`/api` → `http://127.0.0.1:8080`) is already in place
- All 2408 tests pass
- End-to-end frontend → proxy → API connectivity verified

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
- [[2026-09-10-phase-7-3-entity-investigation-architecture]]
