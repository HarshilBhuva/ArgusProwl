"""Frontend static file serving and SPA fallback for single-process mode.

Serves React production build from ``frontend/dist/`` with:
- Fast static-file responses for known assets.
- SPA fallback (returns ``index.html``) for client-side routes.
- Path-traversal protection on every request.
"""
from __future__ import annotations

import logging
import mimetypes
from pathlib import Path

logger = logging.getLogger(__name__)

# Resolve the frontend distribution directory relative to the project root.
_PROJECT_ROOT = Path(__file__).resolve().parents[3]
FRONTEND_DIST_DIR = _PROJECT_ROOT / "frontend" / "dist"

# Paths that must always be served by the API / OpenAPI machinery, never by the
# frontend fallback.  Added as a safety net so that any future OpenAPI route
# changes do not accidentally get swallowed by the catch-all SPA handler.
_RESERVED_PREFIXES = ("/api/", "/docs", "/redoc", "/openapi.json", "/favicon", "/icons")


def get_frontend_dist_dir() -> Path:
    """Return the resolved frontend distribution directory."""
    return FRONTEND_DIST_DIR


def validate_frontend_build() -> None:
    """Raise ``RuntimeError`` if the frontend build directory is missing."""
    if not FRONTEND_DIST_DIR.is_dir():
        raise RuntimeError(
            "Frontend production build not found at frontend/dist/. "
            "Run: cd frontend && npm run build"
        )


def _is_path_traversing(resolved_path: Path) -> bool:
    """Return ``True`` if *resolved_path* escapes *FRONTEND_DIST_DIR*."""
    try:
        resolved_path.relative_to(FRONTEND_DIST_DIR.resolve())
        return False
    except ValueError:
        return True


def serve_frontend_file(path: str) -> tuple[bytes | None, str | None, int]:
    """Resolve a requested path against the frontend dist and return content.

    Returns:
        ``(content, content_type, status_code)`` — *content* and *content_type*
        are ``None`` when the path does not correspond to a file (404).
    """
    if not path or path == "/":
        return None, None, 404

    # Normalise: strip leading slash for the filesystem lookup.
    safe_path = path.lstrip("/")
    if not safe_path:
        return None, None, 404

    # Reject dotfiles and any component containing ".." before resolution.
    parts = Path(safe_path).parts
    for part in parts:
        if part == ".." or (part.startswith(".") and part not in (".", "..")):
            return None, None, 403

    candidate = FRONTEND_DIST_DIR / safe_path
    resolved = candidate.resolve()

    if _is_path_traversing(resolved) or not resolved.is_file():
        return None, None, 404

    content_type = mimetypes.guess_type(str(resolved))[0] or "application/octet-stream"

    try:
        content = resolved.read_bytes()
    except OSError as exc:
        logger.warning("Failed to read frontend asset %s: %s", resolved, exc)
        return None, None, 500

    return content, content_type, 200
