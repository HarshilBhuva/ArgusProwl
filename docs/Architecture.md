# Architecture Documentation – Threat Hunter

## Architectural Philosophy

Threat Hunter is designed following **Clean Architecture** principles. The core domain and infrastructure are strictly decoupled from operational modules and external integrations.

```
       +-------------------------------------------------------+
       |                     CLI (main.py)                     |
       +-------------------------------------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |               Application Lifecycle Core              |
       |                   (app/core/app.py)                   |
       +-------------------------------------------------------+
             |                     |                     |
             v                     v                     v
   +-------------------+ +-------------------+ +-------------------+
   | Config Subsystem  | | Logging Subsystem | |   Event System    |
   | (ConfigManager)   | | (LoggerFactory)   | |   (EventBus)      |
   +-------------------+ +-------------------+ +-------------------+
             \                     |                     /
              +--------------------+--------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |               Dependency Injection Container          |
       |                (ServiceContainer / IoC)               |
       +-------------------------------------------------------+
                                   |
                                   v
       +-------------------------------------------------------+
       |                  Interfaces / Contracts               |
       | (LogSource, Parser, Detector, RuleEngine, Alert, etc) |
       +-------------------------------------------------------+
```

## Layer Responsibilities

1. **Constants & Exceptions (`app/constants/`, `app/exceptions/`)**:
   - Zero-dependency base layer containing application path resolvers, log names, exit codes, severity enums, and exception hierarchy.

2. **Models (`app/models/`)**:
   - Pure, validated data containers (dataclasses) representing domain entities: `Alert`, `Event`, `NormalizedEvent`, `DetectionResult`, `Incident`, `SystemStatus`, and `AppConfiguration`.

3. **Interfaces (`app/interfaces/`)**:
   - Strict Abstract Base Classes (`ABC`) defining contract rules for all future pipeline components (Parsers, Detectors, Rule Engines, Alert Providers, Reporters, Storage, and Plugins).

4. **Utilities (`app/utils/`)**:
   - Stateless helper modules for file operations, JSON serialization, path safety, data validation, and UTC datetime management.

5. **Configuration System (`app/config/`)**:
   - Settings loader merging default configs, YAML overrides, and environment variables (`TH_` prefixed). Validates inputs and supplies typed `AppConfiguration` instances.

6. **Logging System (`app/logging/`)**:
   - Centralized `LoggerFactory` offering ANSI colored console output, rotating file logs, and structured JSON logs.

7. **Event System (`app/events/`)**:
   - Decoupled `EventBus` and `EventDispatcher` supporting publish/subscribe for internal platform events with subscriber exception isolation.

8. **Dependency Injection (`app/dependency_injection/`)**:
   - Thread-safe `ServiceContainer` supporting singleton and transient service resolution.

9. **Services & Core (`app/services/`, `app/core/`)**:
   - System diagnostics (`HealthService`) and application lifecycle orchestration (`Application`).

10. **Feature Engineering (`app/feature_engineering/`)**:
    - Sliding window aggregation, statistical calculations, and feature vector generation.
    - Transforms raw ConnectionEvents into FeatureVectors suitable for detection.

11. **Detection (`app/detection/`)**:
    - Detector registry, detection manager, and concrete detector implementations.
    - Plugin-based architecture for easy extension with new detection rules.

12. **Decision Engine (`app/decision_engine/`)**:
    - Alert creation, deduplication, correlation, severity normalization, and suppression.
    - Only component authorized to create final Alert objects.

13. **Alerting (`app/alerting/`)**:
    - Alert manager and pluggable alert providers (console, JSON, email, Slack, etc.).
    - Supports multiple output destinations without modifying core logic.

14. **Metrics (`app/metrics/`)**:
    - Lightweight, thread-safe metrics collection (Counters, Gauges, Histograms).
    - Provides observability into system performance and operational health.

15. **Replay (`app/replay/`)**:
    - Log replay engine for testing and debugging detection pipelines.
    - Reuses production ingestion and detection components.

16. **Storage adapters (`app/storage/`)**:
    - Repositories depend only on the `Storage` contract. `SQLiteAdapter` is the local Phase 1 implementation; PostgreSQL, ClickHouse, and Redis adapters are intentionally documented skeletons.
    - This boundary prevents business logic from acquiring database-specific imports and lets deployment topology change without rewriting use cases.

17. **Plugins (`app/plugins/`)**:
    - The instance-scoped registry and safe loader define a future plugin boundary. Phase 1 discovers no code and performs no dynamic imports.

## Data Flow

The complete detection pipeline flows as follows:

```
Zeek Log Source (app/services/zeek_log_source.py)
    ↓
Parser (app/services/zeek_conn_log_parser.py)
    ↓
ConnectionEvent (app/models/connection_event.py)
    ↓
EventBus (app/events/event_bus.py)
    ↓
FeatureExtractor (app/feature_engineering/feature_extractor.py)
    ↓ [SlidingWindow aggregation]
FeatureVector (app/feature_engineering/feature_vector.py)
    ↓
DetectorRegistry (app/detection/detector_registry.py)
    ↓
Detectors (app/detection/detectors/*.py)
    ↓
DetectionResult (app/models/detection_result.py)
    ↓
DecisionEngine (app/decision_engine/decision_engine.py)
    ↓ [Deduplication, Correlation, Severity Normalization]
Alert (app/models/alert.py)
    ↓
AlertManager (app/alerting/alert_manager.py)
    ↓
AlertProviders (app/alerting/*_provider.py)
    ↓
Console / JSON / Future Providers
```

### Canonical future ingestion flow

```
Collector → Parser → NormalizedEvent → Feature Engineering → Detection
```

`NormalizedEvent` is the stable boundary after parsing. It carries schema version, UUID identity, UTC timestamp, common host/network/process fields, raw source data, tags, metadata, and extensible attributes. Zeek-specific models remain compatible with the current pipeline; future collectors target this canonical model rather than making detectors vendor-aware.

### Storage adapter purpose

SQLite is appropriate for a single-node foundation with transactional local persistence. PostgreSQL is reserved for shared transactional deployments, ClickHouse for high-volume analytical event storage, and Redis for ephemeral low-latency/cache workloads. Each conforms to `Storage`; repositories never name an adapter, preserving dependency inversion.

### Plugin lifecycle

A trusted future host will discover manifests, validate them, construct plugin objects, call `initialize()`, then `register()`. Shutdown calls `shutdown()`; `health()` reports readiness. The Phase 1 loader accepts only explicitly supplied `BasePlugin` objects and otherwise returns an empty set, avoiding untrusted code execution.

### Incident before correlation

`Incident` exists now as the UUID-backed, schema-versioned investigation aggregate for alert references and analyst metadata. It contains no grouping or correlation logic: defining the durable domain contract early means the future correlation engine can be added without a persistence or API migration.

## Component Interactions

### 1. Ingestion → Feature Engineering
- `ZeekIngestionService` parses raw log lines into `ConnectionEvent` objects
- Events are published to `EventBus`
- `FeatureExtractor` subscribes to events and maintains per-source-IP `SlidingWindow` instances
- Windows aggregate events and produce `FeatureVector` objects

### 2. Feature Engineering → Detection
- `DetectionManager` receives `FeatureVector` objects
- Dispatches to all enabled detectors via `DetectorRegistry`
- Each detector evaluates the feature vector independently
- Returns `DetectionResult` objects

### 3. Detection → Decision Engine
- `DecisionEngine` processes `DetectionResult` objects
- Applies deduplication (cooldown-based)
- Normalizes severity based on confidence
- Enriches evidence with metadata
- Creates final `Alert` objects

### 4. Decision Engine → Alerting
- `AlertManager` receives `Alert` objects
- Dispatches to all registered `AlertProvider` instances
- Each provider delivers alerts through its channel (console, JSON, etc.)

## Extension Points

### Adding New Detectors
1. Create detector class inheriting from `BaseDetector`
2. Implement `detect()` method
3. Register with `DetectorRegistry`
4. Create YAML rule file in `rules/`

### Adding New Alert Providers
1. Implement `AlertProvider` interface
2. Register with `AlertManager`
3. Provider is automatically used for all alerts

### Adding New Metrics
1. Register metric with `MetricsCollector`
2. Instrument code using counters, gauges, or histograms
3. Metrics are automatically collected and reportable

## Dependency Graph

```
app/core/application.py
    ├── app/config/
    ├── app/logging/
    ├── app/events/
    ├── app/dependency_injection/
    └── [Phase 2 Components]
        ├── app/feature_engineering/
        │   └── app/models/connection_event.py
        ├── app/detection/
        │   ├── app/feature_engineering/
        │   └── app/models/
        ├── app/decision_engine/
        │   └── app/models/alert.py
        ├── app/alerting/
        │   └── app/models/alert.py
        ├── app/metrics/
        └── app/replay/
            ├── app/feature_engineering/
            ├── app/detection/
            └── app/services/
