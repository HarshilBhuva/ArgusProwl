"""FastAPI application factory.

Creates the FastAPI application with proper middleware, CORS, and error handling.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from argusprowl.api.frontend_serving import FRONTEND_DIST_DIR

logger = logging.getLogger(__name__)


def create_api_app(
    *,
    title: str = "Threat Hunter API",
    description: str = "Threat Hunter - Modular Host-Based Threat Detection Platform API",
    version: str = "0.1.0",
    cors_origins: list[str] | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application.

    Args:
        title: API title.
        description: API description.
        version: API version.
        cors_origins: List of allowed CORS origins. Empty list disables CORS.

    Returns:
        Configured FastAPI application instance.
    """
    app = FastAPI(
        title=title,
        description=description,
        version=version,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )

    # Configure CORS
    if cors_origins:
        from fastapi.middleware.cors import CORSMiddleware
        app.add_middleware(
            CORSMiddleware,
            allow_origins=cors_origins,
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
        )
        logger.info("CORS enabled for origins: %s", cors_origins)
    else:
        logger.info("CORS disabled (no origins configured)")

    # Import and include routes
    from argusprowl.api.routes import router, operational_router
    app.include_router(router)
    app.include_router(operational_router)

    # Frontend static-file and SPA fallback routes (single-process mode).
    # Placed *after* API routes so that API paths take precedence in FastAPI's
    # route table.  The factory fails closed when the production build is
    # expected but missing so the launcher can surface a clear error.
    from argusprowl.api.frontend_serving import serve_frontend_file, validate_frontend_build

    # Always validate — the single-process product requires a frontend build.
    validate_frontend_build()

    if FRONTEND_DIST_DIR.exists():

        @app.get("/assets/{path:path}")
        async def serve_asset(path: str) -> Any:  # noqa: ANN401
            """Serve a static asset from the frontend build directory."""
            # The route captures the sub-path after "/assets/"; prefix it back
            # so serve_frontend_file resolves against frontend/dist/assets/.
            content, content_type, status = serve_frontend_file(f"assets/{path}")
            if content is None:
                from fastapi.responses import PlainTextResponse
                return PlainTextResponse("Not Found", status_code=status)
            from starlette.responses import Response
            return Response(content=content, media_type=content_type, status_code=status)

        @app.get("/{path:path}")
        async def serve_spa(path: str) -> Any:  # noqa: ANN401
            """SPA fallback: serve index.html for client-side routes."""
            # Never intercept API, OpenAPI, or docs paths — they must
            # remain JSON/HTML via the routes registered above.
            if any(path.startswith(prefix) for prefix in ("api/", "docs", "redoc", "openapi.json")):
                from fastapi.responses import JSONResponse
                return JSONResponse(content={"detail": "Not Found", "status_code": 404}, status_code=404)
            content, content_type, status = serve_frontend_file(path)
            if content is not None:
                from starlette.responses import Response
                return Response(content=content, media_type=content_type, status_code=status)
            # SPA fallback: return index.html for every unknown UI route.
            from starlette.responses import HTMLResponse
            idx = serve_frontend_file("index.html")
            if idx[0] is None:
                from fastapi.responses import PlainTextResponse
                return PlainTextResponse("Not Found", status_code=404)
            return HTMLResponse(content=idx[0])

    # Custom error handlers
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        """Handle validation errors with structured response."""
        logger.debug("Validation error: %s", exc.errors())
        return JSONResponse(
            status_code=422,
            content={
                "detail": exc.errors(),
                "status_code": 422,
            },
        )

    @app.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        """Handle unexpected exceptions without leaking internals."""
        logger.warning("Unhandled exception: %s", exc, exc_info=True)
        return JSONResponse(
            status_code=500,
            content={
                "detail": "Internal server error",
                "status_code": 500,
            },
        )

    return app
