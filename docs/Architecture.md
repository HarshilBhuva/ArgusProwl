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
   - Pure, validated data containers (dataclasses) representing domain entities: `Alert`, `Event`, `DetectionResult`, `SystemStatus`, and `AppConfiguration`.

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
