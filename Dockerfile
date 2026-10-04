# syntax=docker/dockerfile:1
# argusprowl product image: compiled React frontend + FastAPI backend,
# single process, non-root, deterministic builds.

ARG UV_VERSION=0.7.13

# --- Stage 1: Frontend build (Node 22 LTS, pinned package-lock) ---
FROM node:22-alpine AS frontend-builder

WORKDIR /build

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# --- Stage 2: Runtime (Python 3.13, non-root) ---
FROM python:3.13-slim AS runtime

# Pinned uv binary from the official image, parameterized by the UV_VERSION
# ARG above so the version stays a single source of truth. BuildKit (used by
# CI / `docker buildx`) expands the ARG inside `COPY --from=`. On a classic
# (non-BuildKit) builder this exact line is not supported; in that case pull
# and tag the image locally (`docker tag ghcr.io/astral-sh/uv:0.7.13 uv:0.7.13`)
# and reference the local tag, but the committed canonical form is the
# `--from=ghcr.io/...${UV_VERSION}` reference asserted by the integration tests.
COPY --from=ghcr.io/astral-sh/uv:${UV_VERSION} /uv /usr/local/bin/

WORKDIR /app

# Backend source, config, detection rules, package metadata.
COPY src/ ./src/
COPY config/ ./config/
COPY pyproject.toml uv.lock ./

# Runtime dependencies from the committed lockfile (no dev group).
# `--no-install-project` skips the self-package build; third-party deps go
# into `.venv` which is created as root but owned by the later `user`.
# The self-package is NOT needed in `.venv` because we run via
# `uv run --with argusprowl`, which installs it on demand in the user's
# cache. This avoids `setuptools.build_editable` failing on a read-only
# source layer (uv builds in an isolated tmpdir the user owns).
RUN uv sync --frozen --no-dev --no-install-project

# Compiled frontend assets -> /app/static (resolved by api/app._static_dir()).
COPY --from=frontend-builder /build/dist/ ./static/

# Runtime state directories (SQLite storage, logs).
RUN mkdir -p /app/data /app/logs
VOLUME ["/app/data", "/app/logs"]

# Non-root user (create one; python:slim does not ship a `user` entry).
# chown the runtime working tree (src, static, data, logs, .venv) so the
# user can write log files and SQLite state at runtime. `gosu` is installed
# so `docker-compose` can pre-chown the named-volume mounts (which remain
# root-owned on first attach) and then `gosu user` the actual process so
# the rest of the container runs non-root.
RUN useradd -m -u 1000 user \
 && chown -R user:user /app/src /app/static /app/data /app/logs /app/.venv \
 && apt-get update \
 && apt-get install -y --no-install-recommends gosu \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* \
 && gosu user true
USER user

# Product API port (matches config/default.yaml api.port).
EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=10s \
  CMD ["/usr/local/bin/uv", "run", "python", "-c", \
       "import urllib.request,sys;\nr=urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3);sys.exit(0 if r.status==200 else 1)"]

CMD ["/usr/local/bin/uv", "run", "python", "-m", "argusprowl", "server"]
