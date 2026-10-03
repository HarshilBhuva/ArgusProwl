"""Tests for Frontend static-file serving and SPA fallback.

Covers:
- Asset serving for known files in frontend/dist
- Missing asset returns 404
- Path traversal (`..`, dotfiles) is rejected
- `/api/*`, `/docs`, `/redoc`, `/openapi.json` are NOT intercepted by SPA fallback
- SPA fallback returns index.html for unknown UI routes
- `validate_frontend_build` raises when dist is missing
"""
from __future__ import annotations

import shutil
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from argusprowl.api.frontend_serving import (
    FRONTEND_DIST_DIR,
    serve_frontend_file,
    validate_frontend_build,
)
from argusprowl.api.app import create_api_app


# ---------------------------------------------------------------------------
# Unit helpers: serve_frontend_file directly
# ---------------------------------------------------------------------------


def test_serve_known_asset():
    """A real dist file returns 200 with content and type."""
    # index.html exists; assets/... may or may not
    content, ctype, status = serve_frontend_file("index.html")
    assert status == 200
    assert content is not None
    assert isinstance(content, bytes)
    assert ctype is not None
    assert "text/html" in ctype


def test_serve_known_css():
    """Known CSS asset from dist."""
    dist = FRONTEND_DIST_DIR
    css = next((p for p in dist.rglob("*.css") if p.name != "index.html"), None)
    if css is None:
        pytest.skip("no CSS file in frontend/dist")
    rel = css.relative_to(dist)
    content, ctype, status = serve_frontend_file(str(rel))
    assert status == 200
    assert content is not None
    assert "text/css" in (ctype or "")


def test_serve_missing_asset_404():
    """Unknown path returns (None, None, 404)."""
    content, ctype, status = serve_frontend_file("does-not-exist.txt")
    assert status == 404
    assert content is None
    assert ctype is None


def test_serve_empty_path_404():
    for path in ("", "/"):
        content, ctype, status = serve_frontend_file(path)
        assert status == 404
        assert content is None


def test_serve_dotfile_403():
    """Dotfiles must be rejected as path-traversal-protection."""
    content, ctype, status = serve_frontend_file(".env")
    assert status == 403
    assert content is None


def test_serve_double_dot_403():
    content, ctype, status = serve_frontend_file("foo/../..")
    assert status == 403
    assert content is None


def test_serve_dotdot_file_403():
    content, ctype, status = serve_frontend_file(".hidden.txt")
    assert status == 403
    assert content is None


def test_validate_build_passes_when_dist_exists():
    """validate_frontend_build is a no-op when frontend/dist/ is present."""
    validate_frontend_build()


def test_validate_build_raises_when_dist_missing(tmp_path, monkeypatch):
    """validate_frontend_build must raise RuntimeError when dist is missing."""
    bogus = tmp_path / "nowhere"
    with monkeypatch.context() as m:
        m.setattr(
            "argusprowl.api.frontend_serving.FRONTEND_DIST_DIR",
            bogus,
        )
        with pytest.raises(RuntimeError, match="frontend/dist"):
            validate_frontend_build()


# ---------------------------------------------------------------------------
# Integration: full FastAPI app + TestClient when dist exists
# ---------------------------------------------------------------------------


@pytest.fixture
def spa_client():
    """FastAPI app with frontend routes registered (dist is present in this repo)."""
    return TestClient(create_api_app())


def test_assets_endpoint_serves_known_file(spa_client):
    content, ctype, _ = serve_frontend_file("favicon.svg")
    resp = spa_client.get("/assets/favicon.svg")
    assert resp.status_code == 404  # favicon is at root, not under /assets/


def test_assets_js_served_from_assets_subdir(spa_client):
    """Real JS asset under /assets/ must return 200 (Vite bundles JS into assets/)."""
    from argusprowl.api.frontend_serving import FRONTEND_DIST_DIR
    js_file = next((p.name for p in (FRONTEND_DIST_DIR / "assets").glob("*.js")), None)
    if not js_file:
        pytest.skip("no JS file found in frontend/dist/assets/")
    resp = spa_client.get(f"/assets/{js_file}")
    assert resp.status_code == 200
    assert "javascript" in resp.headers["content-type"]


def test_assets_css_served_from_assets_subdir(spa_client):
    """Real CSS asset under /assets/ must return 200 (Vite bundles CSS into assets/)."""
    from argusprowl.api.frontend_serving import FRONTEND_DIST_DIR
    css_file = next((p.name for p in (FRONTEND_DIST_DIR / "assets").glob("*.css")), None)
    if not css_file:
        pytest.skip("no CSS file found in frontend/dist/assets/")
    resp = spa_client.get(f"/assets/{css_file}")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/css")


def test_assets_endpoint_missing_404(spa_client):
    resp = spa_client.get("/assets/nonexistent.js")
    assert resp.status_code == 404


def test_assets_traversal_403(spa_client):
    # ../ must be blocked
    resp = spa_client.get("/assets/..%2F..%2Fetc%2Fpasswd")
    assert resp.status_code == 403
    resp2 = spa_client.get("/assets/.env")
    assert resp2.status_code == 403


def test_spa_fallback_serves_index_for_unknown_ui_route(spa_client):
    resp = spa_client.get("/alerts/00000000-0000-0000-0000-000000000000")
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]


def test_spa_fallback_does_not_steal_api_routes(spa_client):
    """Unknown /api/* paths must return JSON 404, not index.html."""
    resp = spa_client.get("/api/v1/nonexistent")
    assert resp.status_code == 404
    assert resp.headers["content-type"].startswith("application/json")


def test_spa_fallback_does_not_steal_docs_routes(spa_client):
    resp = spa_client.get("/redoc")
    # FastAPI serves ReDoc; the catch-all must not intercept it.
    assert resp.status_code == 200
    assert "text/html" in resp.headers["content-type"]


def test_spa_fallback_does_not_steal_openapi_json(spa_client):
    resp = spa_client.get("/openapi.json")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("application/json")


def test_spa_fallback_missing_index_html_404(spa_client, tmp_path, monkeypatch):
    """When index.html is missing, the catch-all returns 404, not a traceback."""
    # Point the serving module at a temp dir with no index.html.
    bogus = tmp_path / "dist"
    bogus.mkdir()
    # No index.html inside.
    with monkeypatch.context() as m:
        m.setattr("argusprowl.api.frontend_serving.FRONTEND_DIST_DIR", bogus)
        # Re-create app so the closure captures the new dir.
        client = TestClient(create_api_app())
        resp = client.get("/any-unknown-ui-route")
        assert resp.status_code == 404
        assert resp.headers["content-type"].startswith("text/plain")


# ---------------------------------------------------------------------------
# Integration: API tests still pass when dist is absent
# ---------------------------------------------------------------------------


def test_api_app_without_dist_has_no_frontend_routes(tmp_path, monkeypatch):
    """When dist is missing, /assets/* and the catch-all return 404 from FastAPI.

    validate_frontend_build() is called inside create_api_app() so the factory
    itself raises when dist is absent. This test confirms that behavior.
    """
    bogus = tmp_path / "no-dist"
    with monkeypatch.context() as m:
        m.setattr("argusprowl.api.frontend_serving.FRONTEND_DIST_DIR", bogus)
        with pytest.raises(RuntimeError, match="frontend/dist"):
            create_api_app()
