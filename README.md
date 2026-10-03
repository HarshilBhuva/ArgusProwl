# ArgusProwl — Threat Hunter

A production-grade, modular, object-oriented host-based cybersecurity threat detection platform built with Python 3.13+.

## Overview

**ArgusProwl — Threat Hunter** provides the foundational architecture for enterprise-grade threat hunting and detection. Designed using **Clean Architecture**, **SOLID principles**, and **Dependency Injection**, the platform offers a modular base ready for scalable log ingestion, rule engine execution, machine learning detection, alerting, and incident management.

## Key Infrastructure Features (Phase 1)

- **Configuration System**: Multi-source settings loader supporting YAML files, environment variable overrides (`TH_` prefix), validation, and typed dataclass configuration access.
- **Logging System**: Centralized logger factory providing ANSI colored console logs, rotating file handlers, and structured JSON logging.
- **Event Bus**: In-process event architecture supporting type-safe internal event publishing, subscriber filtering, and isolated error handling.
- **Dependency Injection**: Thread-safe IoC container supporting singleton and transient service registrations with factory-based resolution.
- **Abstract Core Interfaces**: Complete suite of Abstract Base Classes (contracts) for LogSources, Parsers, Detectors, RuleEngines, AlertProviders, Reporters, Storage, and Plugins.
- **System Health Checks**: Automated subsystem diagnostics evaluating configuration state, logging readiness, event bus activity, and disk space.
- **CLI Entry Point**: Process-level command-line launcher with support for `--config` overrides, `health` diagnostics, and structured exit codes.

## Quick Start

### Prerequisites

- Python 3.13 or higher
- `pyyaml` (installed automatically via `pip`)

### Installation & Setup

```bash
# Clone the repository
git clone https://github.com/your-org/Threat_Hunter.git
cd Threat_Hunter

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install in editable mode with dev tools
pip install -e ".[dev]"
```

### Running the Application

```bash
# Display CLI help
python main.py --help

# Run health check diagnostics
python main.py health

# Run default application startup and lifecycle
python main.py

# Run with custom configuration file
python main.py --config config/default.yaml
```

### Running Tests

```bash
pytest
```
