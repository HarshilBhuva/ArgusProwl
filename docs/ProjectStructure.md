# Project Structure – Threat Hunter

```text
Threat_Hunter/
├── main.py                          # CLI entry point
├── pyproject.toml                   # Project metadata, dependencies, and tool settings
├── .gitignore                       # Git ignore patterns
│
├── config/                          # Configuration files
│   └── default.yaml                 # Default YAML configuration
│
├── data/                            # Runtime data directory (.gitkeep)
├── logs/                            # Runtime log outputs (.gitkeep)
├── rules/                           # Threat detection rules (.gitkeep, Phase 2+)
├── reports/                         # Generated report outputs (.gitkeep, Phase 2+)
├── scripts/                         # Operational helper scripts (.gitkeep)
│
├── docs/                            # Documentation
│   ├── README.md                    # Project overview & quickstart
│   ├── Architecture.md              # System design & Clean Architecture breakdown
│   ├── ProjectStructure.md          # Annotated directory tree
│   └── CONTRIBUTING.md              # Contributor & coding style guidelines
│
├── app/                             # Core Application Source Package
│   ├── __init__.py
│   ├── constants/                   # Enums, paths, defaults, and exit codes
│   │   ├── __init__.py
│   │   ├── defaults.py
│   │   ├── exit_codes.py
│   │   ├── log_names.py
│   │   ├── paths.py
│   │   └── severity.py
│   ├── exceptions/                  # Hierarchy rooted at ThreatHunterError
│   │   ├── __init__.py
│   │   └── exceptions.py
│   ├── models/                      # Dataclasses & value objects
│   │   ├── __init__.py
│   │   ├── alert.py
│   │   ├── configuration.py
│   │   ├── detection_result.py
│   │   ├── event.py
│   │   ├── metadata.py
│   │   └── system_status.py
│   ├── interfaces/                  # Abstract Base Classes (Contracts)
│   │   ├── __init__.py
│   │   ├── alert_provider.py
│   │   ├── detector.py
│   │   ├── event_subscriber.py
│   │   ├── log_source.py
│   │   ├── parser.py
│   │   ├── plugin.py
│   │   ├── reporter.py
│   │   ├── rule_engine.py
│   │   └── storage.py
│   ├── utils/                       # Stateless helper utilities
│   │   ├── __init__.py
│   │   ├── file_helpers.py
│   │   ├── json_helpers.py
│   │   ├── path_helpers.py
│   │   ├── time_utils.py
│   │   └── validation_helpers.py
│   ├── config/                      # Configuration loader & manager
│   │   ├── __init__.py
│   │   ├── config_loader.py
│   │   ├── config_manager.py
│   │   └── config_validator.py
│   ├── logging/                     # Logger factory & custom formatters
│   │   ├── __init__.py
│   │   ├── formatters.py
│   │   ├── handlers.py
│   │   └── logger_factory.py
│   ├── events/                      # Event bus & dispatcher
│   │   ├── __init__.py
│   │   ├── event_base.py
│   │   ├── event_bus.py
│   │   └── event_dispatcher.py
│   ├── dependency_injection/        # IoC Service container
│   │   ├── __init__.py
│   │   └── container.py
│   ├── services/                    # Application services
│   │   ├── __init__.py
│   │   └── health_service.py
│   └── core/                        # Application orchestrator
│       ├── __init__.py
│       └── application.py
│
└── tests/                           # Pytest Test Suite
    ├── __init__.py
    ├── conftest.py                  # Pytest fixtures & setup/teardown
    ├── test_application.py
    ├── test_config.py
    ├── test_constants.py
    ├── test_di_container.py
    ├── test_events.py
    ├── test_exceptions.py
    ├── test_logging.py
    ├── test_models.py
    ├── test_utils.py
    └── test_health_service.py
```
