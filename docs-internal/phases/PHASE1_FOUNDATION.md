# Phase 1 Foundation

## Result

Phase 1 is now a source-neutral platform foundation. `Application` is the composition root: it loads validated typed configuration, initializes logging, builds instance-owned runtime dependencies, emits lifecycle events, and releases resources in reverse ownership order. `main.py` is only a command adapter (`start`/`run`, `replay`, `validate-config`, `health`, and `--version`).

The existing Zeek code remains outside that core. Future Sysmon, Windows Event, Linux Audit, Suricata, and cloud implementations enter through `Collector` and `Parser`, then produce `NormalizedEvent`; detection therefore does not need a source-specific dependency.

## Architecture and rationale

| Recommendation | Why / trade-off | Complexity and scale | Maintainability |
| --- | --- | --- | --- |
| Instance-owned composition root and DI container | Removes cross-application leakage from runtime state and makes tests/in-process deployments deterministic. The compatibility singleton APIs remain for old callers, so they should not be used by new services. | Resolution is average **O(1)**; lazy singleton construction is **O(1)** plus factory cost. Space is **O(s)** registrations. One container per process worker supports horizontal scale. | Concrete adapters live in one place, making dependency replacement auditable. |
| Interface registration (`Storage`, collectors, parsers, detectors, reporters, alert, enrichment, correlation, plugins) | Business code depends on contracts, allowing PostgreSQL/Redis/ClickHouse or new telemetry sources without import rewrites. The trade-off is extra types and adapter tests. | Interface dispatch is **O(1)**; no material memory cost beyond instances. Distributed implementations can replace local adapters. | Clear ownership and test doubles reduce coupling and circular imports. |
| Typed YAML config with env overlay and validated reload seam | Defaults < YAML < `TH_` environment variables gives deployment control while dataclasses make consumption explicit. `reload_if_changed` is intentionally polling-only; a file watcher/SIGHUP adapter may call it later. Runtime consumers must opt in to reload callbacks. | Deep merge is **O(n)** in config keys; storage **O(n)**. Configuration is tiny and does not affect event throughput. | Invalid configuration fails at the boundary rather than deep in services. |
| SQLite `Storage` adapter plus generic repository | SQLite provides transactional local durability; repositories stop persistence mechanics leaking into use cases. JSON documents are flexible during early schema evolution. Trade-off: JSON is not suitable for high-cardinality analytical queries. | PK reads/writes are roughly **O(log n)**; `list` uses indexed collection ordering and **O(k)** returned space. WAL supports concurrent readers, but a single writer limits one-node ingestion throughput. Swap the adapter for ClickHouse/PostgreSQL at scale. | The storage contract protects domain code from database migrations and drivers. |
| Event bus with synchronous default, executor-ready async publishing, and priority field | Synchronous delivery is deterministic for Phase 1; `publish_async` permits incremental background consumers. Priority is part of the event contract so a future bounded priority queue can be introduced without changing producers. Trade-off: current async executor is not a durable queue or ordering guarantee. | Subscriber snapshot and dispatch are **O(subscribers)**; subscription storage is **O(subscriptions)**. Workers scale within a process; broker adapters can scale across nodes. | Subscriber failures are isolated, preventing plugin failures from stopping core lifecycle. |
| Structured/rotating logging, metrics and typed snapshots | Existing logging config controls console, rotation and JSON output; metrics expose counters, gauges, histograms, timers, typed snapshots, and pull-based resource hooks. Trade-off: in-memory metrics reset on restart; an exporter belongs in a later observability adapter. | Counter/gauge operations are **O(1)**; histogram observation is **O(buckets)** and **O(buckets)** space; resource sampling is **O(h)** hooks. Exporters can scrape each worker independently. | Operational behavior is configured instead of scattered across modules. |

## Lifecycle

```text
CLI -> Application.startup
       -> configuration + validation -> logging -> container registrations
       -> EventBus SYSTEM_STARTUP

Application.shutdown -> SYSTEM_SHUTDOWN -> close Storage/EventBus -> clear container
```

Startup failures are wrapped as `LifecycleError` with a cause; shutdown is idempotent and releases owned resources. The centralized exception tree includes configuration, dependency, lifecycle, parser, detection, storage, event, plugin, and alert failure categories.

## Data flow for future phases

```text
Collector -> Parser -> Event -> Normalizer -> NormalizedEvent
                                      |          |-> EnrichmentProvider
                                      |          |-> Detector -> DetectionResult -> AlertProvider
                                      |          `-> CorrelationEngine -> Alert
                                      `-> Repository(Storage)
```

`NormalizedEvent` holds canonical source type, event kind, UTC time, tags, source reference, and extension attributes. This deliberately keeps detection rules independent of Zeek field names.

## Operational notes

Use `python main.py validate-config`, `python main.py health`, and `python main.py start`. `run` remains an alias for compatibility. The Phase 1 `start` command initializes the foundation and exits because no long-running collector is registered yet; a future collector host will own the blocking service loop and signal handling rather than putting that logic in `main.py`.

## Related Documents

- [[Architecture]]
