"""Tests for Docker product packaging.

These are static source-inspection tests (no docker required) that enforce
the invariants the product image depends on:

- Dockerfile determinism: ``npm ci`` (no ``npm install``), pinned uv,
  frozen lockfile, non-root user, port 8080, static assets copied to
  ``/app/static``.
- Compose product-only: exactly one service (argusprowl), port 8080,
  no research infrastructure (clickhouse/zeek/vector/sliver).
- The CLI ``server`` subcommand is what the container runs.

Run with:  uv run pytest tests/integration/test_docker_product.py -v
"""
from __future__ import annotations

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
DOCKERFILE = REPO_ROOT / "Dockerfile"
COMPOSE_FILE = REPO_ROOT / "docker-compose.yml"


def _dockerfile_text() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def _compose() -> dict:
    return yaml.safe_load(COMPOSE_FILE.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Dockerfile invariants
# ---------------------------------------------------------------------------


def test_dockerfile_uses_npm_ci_not_npm_install():
    """Frontend build must be deterministic (locked package-lock.json)."""
    text = _dockerfile_text()
    assert "npm ci" in text
    assert "npm install" not in text


def test_dockerfile_pins_uv_version():
    """uv binary must be pinned to a version, not 'latest'."""
    text = _dockerfile_text()
    assert "UV_VERSION" in text
    # The uv image reference must use the pinned arg, not :latest
    assert "ghcr.io/astral-sh/uv:${UV_VERSION}" in text
    assert "uv:latest" not in text


def test_dockerfile_uses_frozen_lockfile():
    """Backend deps must come from the committed uv.lock, not be re-resolved."""
    text = _dockerfile_text()
    assert "uv.lock" in text
    assert "uv sync --frozen" in text
    assert "--no-dev" in text


def test_dockerfile_runs_non_root():
    """Product container must not run as root."""
    text = _dockerfile_text()
    assert "USER user" in text
    assert "USER root" not in text


def test_dockerfile_exposes_8080():
    text = _dockerfile_text()
    assert "EXPOSE 8080" in text
    assert "EXPOSE 8000" not in text


def test_dockerfile_copies_frontend_dist_to_app_static():
    """Compiled frontend must land at /app/static (resolved by _static_dir)."""
    text = _dockerfile_text()
    assert "COPY --from=frontend-builder /build/dist/ ./static/" in text


def test_dockerfile_copies_config_for_detection_rules():
    """Detection rules under config/rules must ship in the image."""
    text = _dockerfile_text()
    assert "COPY config/ ./config/" in text
    assert "COPY src/ ./src/" in text


def test_dockerfile_runs_server_subcommand():
    """The image must run the API server, not the full telemetry pipeline."""
    text = _dockerfile_text()
    # CMD runs: uv run python -m argusprowl server
    assert '"argusprowl"' in text and '"server"' in text
    assert '"start"' not in text


def test_dockerfile_has_healthcheck():
    text = _dockerfile_text()
    assert "HEALTHCHECK" in text
    assert "/health" in text


# ---------------------------------------------------------------------------
# Compose product-only invariants
# ---------------------------------------------------------------------------


def test_compose_has_exactly_one_service():
    """Product deployment is a single container — no research services."""
    services = _compose().get("services", {})
    assert set(services) == {"argusprowl"}


def test_compose_exposes_8080_to_host():
    services = _compose()["services"]
    ports = services["argusprowl"]["ports"]
    assert "8080:8080" in ports


def test_compose_no_research_infrastructure():
    """ClickHouse/Zeek/Vector/Sliver must not be part of the product."""
    text = COMPOSE_FILE.read_text(encoding="utf-8").lower()
    for banned in ("clickhouse", "zeek", "vector:", "sliver"):
        assert banned not in text, f"research infra '{banned}' leaked into product compose"


def test_compose_builds_image_from_repo_context():
    service = _compose()["services"]["argusprowl"]
    assert service["build"]["context"] == "."


def test_compose_persists_storage_on_volumes():
    service = _compose()["services"]["argusprowl"]
    volumes = service.get("volumes", [])
    assert any("/app/data" in v for v in volumes)
    assert any("/app/logs" in v for v in volumes)


def test_compose_sets_api_host_for_container_binding():
    service = _compose()["services"]["argusprowl"]
    env = service.get("environment", [])
    assert "TH_API__HOST=0.0.0.0" in env
    assert "TH_API__PORT=8080" in env


# ---------------------------------------------------------------------------
# Build context hygiene
# ---------------------------------------------------------------------------


def test_dockerignore_excludes_dev_only_paths():
    """Dev-only and research infra must not leak into the image context."""
    text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    for banned in (
        ".venv",
        ".git",
        "tests/",
        "scripts/",
        "deploy/",
        "logs/",
        "data/",
        "node_modules",
    ):
        assert banned in text, f".dockerignore must exclude '{banned}'"


def test_dockerignore_does_not_require_removed_requirements_txt():
    text = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    assert "requirements.txt" not in text


def test_cli_server_subcommand_exists():
    """The image CMD must match a real subcommand of the argusprowl CLI."""
    import importlib

    main_mod = importlib.import_module("argusprowl.__main__")
    parser = main_mod.create_parser()
    parser.parse_args(["server", "--config", "/app/config/default.yaml"])  # must not raise
    parser.parse_args(["validate-config"])  # sanity
