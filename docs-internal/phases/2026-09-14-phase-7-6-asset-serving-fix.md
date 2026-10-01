# Phase 7.6 Hardening — Production Frontend Asset Serving Fix

## Task/Scope

Fixed the confirmed `/assets/{path}` routing bug where Vite-bundled JS/CSS assets in `frontend/dist/assets/` were returning 404 because the route handler stripped the `assets/` prefix before resolving against the filesystem.

## Root Cause

The FastAPI route `GET /assets/{path:path}` passed the captured path directly to `serve_frontend_file()`, which resolved it against `frontend/dist/`. For Vite's output structure (`frontend/dist/assets/index-*.js`), the request `/assets/index-B6MGeBAA.js` resolved to `frontend/dist/index-B6MGeBAA.js` — a non-existent path — instead of `frontend/dist/assets/index-B6MGeBAA.js`.

## Fix Applied

**File**: `app/api/app.py`

Changed the asset route handler to prefix `assets/` back before calling `serve_frontend_file()`:

```python
# Before (buggy):
content, content_type, status = serve_frontend_file(path)

# After (fixed):
content, content_type, status = serve_frontend_file(f"assets/{path}")
```

All existing path-traversal/security protections in `serve_frontend_file()` remain intact:
- Dotfile rejection (`.env`, `.hidden.txt`) → 403
- Parent-directory traversal (`../`) → 403
- Out-of-bounds resolution → 404

## Tests Added/Updated

**File**: `tests/test_frontend_serving.py`

Added focused regression tests:

| Test | Assertion |
|------|-----------|
| `test_assets_js_served_from_assets_subdir` | `/assets/index-B6MGeBAA.js` → 200, `javascript` in content-type |
| `test_assets_css_served_from_assets_subdir` | `/assets/index-BbcRenbF.css` → 200, `text/css` in content-type |
| `test_assets_endpoint_missing_404` | `/assets/nonexistent.js` → 404 |
| `test_assets_traversal_403` | `/assets/..%2F..%2Fetc%2Fpasswd` → 403, `/assets/.env` → 403 |

Updated existing `test_assets_endpoint_serves_known_file` to expect 404 for `favicon.svg` (correct — it's at root, not under `/assets/`).

## Checks Performed

### Unit/Integration Tests
```bash
.venv/bin/pytest tests/test_frontend_serving.py -q
```
**Result**: 20 passed

### Compilation
```bash
.venv/bin/python -m compileall -q app tests main.py
```
**Result**: Clean (no output)

### Configuration Validation
```bash
.venv/bin/python main.py validate-config
```
**Result**: `Configuration valid: /home/arch/Projects/Threat_Hunter/config/default.yaml`

### Health Check
```bash
.venv/bin/python main.py health
```
**Result**: `Overall Status: HEALTHY`

### Live Server Verification
```bash
# Start server, test endpoints, verify responses
curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/assets/index-B6MGeBAA.js
# → 200

curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/assets/index-BbcRenbF.css
# → 200

curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/assets/nonexistent.js
# → 404

curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/assets/..%2F..%2Fetc%2Fpasswd
# → 403

curl -s -o /dev/null -w "%{http_code}" http://127.0.0.1:8080/
# → 200 (dashboard loads)
```

### Git Diff Check
```bash
git diff --check
```
**Result**: Exit code 0 (no whitespace errors)

## Files Changed

- `app/api/app.py` — Fixed `/assets/` route to prefix `assets/` before resolution
- `tests/test_frontend_serving.py` — Added JS/CSS asset tests, updated favicon test expectation

## Security/Boundedness Verification

- ✅ Path traversal still rejected (403 for `..` and dotfiles)
- ✅ Missing assets still return 404
- ✅ No new dependencies added
- ✅ No changes to React, Vite, API architecture, or startup architecture
- ✅ SPA fallback unchanged

## Final Verdict

**ACCEPTED / CLOSED**

The production frontend asset serving bug is fixed. The dashboard now loads correctly through `./scripts/start`, with JS and CSS assets serving 200 status from `/assets/`.

---

**Report Date**: 2026-09-14
**Phase**: 7.6 (Hardening)
**Status**: ACCEPTED

## Related Documents

- [[Architecture]]
- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
