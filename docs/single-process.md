# Single-instance runtime and operations

This document describes the current supported deployment shape. ArgusProwl is not a distributed worker system: the application process owns its service container, collector workers, bounded event buffer, event-processing worker, API server, and local persistence connections.

## Process model

<p align="center">
  <img src="assets/architecture-overview.svg" alt="Single-instance ArgusProwl runtime" width="100%" />
</p>

- The application composition root registers services and configured collectors.
- Collector threads produce normalized events into a shared bounded ingestion buffer.
- A dedicated processing thread drains accepted events and executes the core pipeline.
- The API is served by the same application deployment; the React bundle is built into and served by the API application.
- SQLite is the default local persistence backend. Persistent data must live on a durable volume or host path.

The number of configured collectors does not create independent detection workers. Do not assume parallel event-processing throughput or horizontal scale.

## Startup

For a local development install:

```bash
uv sync --frozen
cd frontend && npm ci && npm run build && cd ..
uv run argusprowl server
```

For the full application lifecycle and configured collectors:

```bash
uv run argusprowl start
```

For the containerized single-instance deployment:

```bash
export ARGUSPROWL_API_KEY="$(openssl rand -hex 32)"
docker compose up --build -d
docker compose logs -f argusprowl
```

Compose binds the published API/UI port to host loopback and persists application data and logs in named volumes. Do not remove those volumes during routine upgrades. See the [README quick start](../README.md#quick-start) for exact requirements and commands.

## Ingestion and overload

The ingestion buffer has a configured maximum size and an explicit overflow policy. Depending on configuration, producers can block or incoming/queued events can be dropped. The buffer exposes accepted, processed, failed, dropped, rejected, and depth-related operational signals.

The alert workflow queue is a separate bounded, in-memory queue. It is not the durable alert database. A queue-full condition must be treated as an operational signal, not as a persistence guarantee.

Operators should:
- monitor queue depth and all drop/reject/failure counters;
- size buffer limits for expected burst duration and memory budget;
- validate the configured overflow policy under representative load;
- avoid assuming that a successful collector read means the event was durably retained.

## Shutdown and recovery

Shutdown stops producers, closes the ingestion buffer, and allows the processing worker to drain accepted events within the configured timeout. If a worker does not stop, the application retains dependencies rather than tearing down storage while the worker may still use them. A later shutdown attempt can complete teardown.

Alert and telemetry evidence persistence are separate outcomes. The recovery outbox stores available source/contributor payloads with an alert transaction and supports idempotent replay. It provides at-least-once recovery; it does not provide cross-store atomicity or exactly-once processing. Review [Persistence guarantees](persistence-guarantees.md) and the [backup/restore runbook](backup-operations.md).

## Security posture

- Local development configuration may have API-key authentication disabled. Do not expose that profile to an untrusted network.
- Docker Compose enables authentication. Use high-entropy credentials and named role-bearing keys for multi-operator access.
- Authorization is deny-by-default for the supported viewer, analyst, and admin roles.
- The built-in authentication failure limiter is process-local; it is not a distributed rate limiter.
- For remote access, use TLS termination, network restrictions, least-privilege credentials, and protected persistent volumes.
- Treat telemetry, evidence, logs, and backups as sensitive data.

## Supported and unsupported topology

| Supported in current Beta scope | Not a supported claim |
| --- | --- |
| One instance per environment | Shared multi-tenant SaaS |
| SQLite-backed local persistence | Full PostgreSQL application-store parity |
| Bundled API and web UI | Independently scaled API/worker tiers |
| Configured collectors and offline replay | Bundled universal endpoint sensor |
| Bounded local queues and explicit loss counters | Unlimited buffering or exactly-once ingestion |
| At-least-once alert/evidence reconciliation | Cross-database atomic transactions |
| External reverse proxy for remote access | Public unauthenticated exposure |

For architecture and subsystem responsibilities, see [Architecture](architecture.md). For release limitations and remaining Stable gates, see [Productization and release readiness](productization.md).
