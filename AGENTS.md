# AGENTS.md — Threat Hunter Agent Router

## Overview

Threat Hunter is a modular, high-performance Python threat detection engine that ingests security telemetry (Zeek, Sysmon, Auditd, Suricata) via Vector log-agents and ClickHouse data warehouses. It normalizes events, extracts temporal and statistical flow features, evaluates both deterministic behavioral rules and Machine Learning models (e.g., TLS 1.3 / ECH C2 detection), and generates correlated security alerts.

## Context Routing Matrix

Persistent repository context lives in `docs-internal/`. Historical phase reports are archived in `docs-internal/phases/`. Read **ONLY** the document matching your task from the root of `docs-internal/`:

| Task Type                            | Context File                               | When to Read                                                   |
| ------------------------------------ | ------------------------------------------ | -------------------------------------------------------------- |
| Project status, test counts, roadmap | `docs-internal/CURRENT_STATE.md`           | Starting work, checking current phase or runtime pipeline      |
| Detection rules, scoring, evidence   | `docs-internal/DETECTION_DESIGN.md`        | Writing/modifying detectors, rules, evidence, or ML thresholds |
| Log replay, offline verification     | `docs-internal/REPLAY_GUIDELINES.md`       | Implementing or testing log replay functionality               |
| Writing tests, debugging failures    | `docs-internal/TESTING_GUIDELINES.md`      | Creating tests, fixing test failures, running verification     |
| System architecture, new modules     | `docs-internal/ARCHITECTURE_GUARDRAILS.md` | Adding components, refactoring core abstractions               |

## Context Selection Rules

1. **Default behavior**: Read **ONLY** the single context document required by your specific task.
2. **Do NOT dump context**: Never read all context files for a single task.
3. **Do NOT reread**: Do not repeatedly re-read context files during the same session.
4. **Code is source of truth**: Context files provide intent and constraints; production code in `app/` defines actual behavior.

## Core Execution & Environment Rules

* **Python Environment**: Always use `.venv/bin/python` and `.venv/bin/pytest`. Never use global system Python.
* **Optimized Testing Protocol**: Running the full 2,500+ test suite is a bottleneck. During iterative development, execute **scoped tests only** (e.g., `.venv/bin/pytest tests/test_tls_c2_detector.py`). Save the full regression suite (`.venv/bin/pytest -q`) strictly for milestone verification and final task wrap-up.
* **Design Philosophy**: Prefer `simple -> explicit -> testable -> bounded` over generic or abstract frameworks.
* **Report Outputs**: Provide chat reports as inline text; do not write `.md` files unless requested.

## Agent Reporting Convention

Every agent task must produce a Markdown report archived under `docs-internal/phases/` following this naming convention:

```text
docs-internal/phases/YYYY-MM-DD-<task-name>.md
```

### Task Types Requiring Reports

Reports are required for all task types: coding, research, audit, architecture, implementation, hardening, and verification.

### Report Content Requirements

Each report must accurately document:

* **Task/Scope**: Clear description of what the task covers
* **Work Performed**: Specific actions taken during the session
* **Files Changed**: List of all modified files with paths
* **Tests/Checks Run**: Commands executed and their outcomes
* **Failures/Warnings**: Any errors encountered or warnings issued
* **Remaining Risks/Issues**: Outstanding concerns or follow-up items
* **Final Verdict**: ACCEPTED / CLOSED or HARDENING REQUIRED
* **Code Modification Status**: Explicitly state whether application code was modified

### Integrity Requirement

Agents must never claim checks were performed when they were not. All reported checks must reflect actual execution with verified output.

## Pre-Completion Verification

Before declaring any milestone task complete, execute:

```bash
.venv/bin/python -m compileall -q app tests main.py

# Use targeted testing for iterations:
# .venv/bin/pytest -q tests/test_specific_module.py

# Use full test suite for milestone verification:
.venv/bin/pytest -q

.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

