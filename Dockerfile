# syntax=docker/dockerfile:1
# argusprowl product image: compiled React frontend + FastAPI backend,
# single process, non-root, deterministic builds.

ARG UV_VERSION=0.7.13

# --- Stage 0: UV binary stage (workaround for variable expansion in --from) ---
FROM ghcr.io/astral-sh/uv:${UV_VERSION} AS uv-builder

# --- Stage 1: Frontend build (Node 22 LTS, pinned package-lock) ---
FROM node:22-alpine AS frontend-builder

WORKDIR /build

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# --- Stage 2: Runtime (Python 3.13, non-root) ---
FROM python:3.13-slim AS runtime

# Copy uv binary from the intermediate stage (avoids variable expansion in --from)
COPY --from=uv-builder /uv /usr/local/bin/

WORKDIR /app

# Backend source, config, detection rules, package metadata.
COPY src/ ./src/
COPY config/ ./config/
COPY pyproject.toml uv.lock ./

# Runtime dependencies from the committed lockfile (no dev group).
RUN uv sync --frozen --no-dev --no-install-project

# Compiled frontend assets -> /app/static (resolved by api/app._static_dir()).
COPY --from=frontend-builder /build/dist/ ./static/

# Runtime state directories (SQLite storage, logs).
RUN mkdir -p /app/data /app/logs
VOLUME ["/app/data", "/app/logs"]

# Non-root user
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
