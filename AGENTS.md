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
* **Optimized Testing Protocol**: Running the full 2,500+ test suite on every change is a bottleneck. Default to **change-scoped testing**:
  1. Determine changed files: `git diff --name-only HEAD` (or `--staged` if committed incrementally).
  2. For each changed `app/**/foo.py`, run its direct counterpart `tests/test_foo.py` if it exists.
  3. If a changed file has no direct test counterpart, or is a shared/core module (config, base classes, feature extractors used by multiple detectors), run `.venv/bin/pytest -q -k <module_keyword>` or grep `tests/` for imports of the changed module to find indirect dependents, and include those too.
  4. If a changed file is itself under `tests/`, run only that file.
  - Example: `.venv/bin/pytest tests/test_tls_c2_detector.py tests/test_tls_flow_extractor.py -q`
  - **Never guess the scope silently** — state which files changed and which tests were selected because of them in the task report.
  - Reserve the full regression suite (`.venv/bin/pytest -q`) for: milestone verification, final task wrap-up, changes to shared/core modules with broad blast radius, and pre-merge sign-off. Do not run it on every iteration.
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
* **Tests/Checks Run**: Commands executed and their outcomes, plus which changed files each selected test scope covers (per the change-scoped testing rule above)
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

# Default: change-scoped tests derived from `git diff --name-only` (see Optimized Testing Protocol above)
# .venv/bin/pytest -q tests/test_<changed_module>.py [tests/test_<dependent_module>.py ...]

# Full suite: milestone verification, shared/core-module changes, and final pre-merge sign-off ONLY
# .venv/bin/pytest -q

.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```
## Repository Architecture & Knowledge Graph
- This project maintains a lightweight Knowledge Graph mapping all documentation, phase reports, and code components.
- **Mandatory First Step:** Before answering architectural, debugging, or feature-planning questions, you MUST read `context_graph.json` located at the project root.
- **Graph Traversal:** Use the graph to identify which phase reports (`type: phase_report`) and code modules (`USES_COMPONENT` edges) are related to the current task.
- **Targeted Reading:** Only read the specific source files identified by the graph. Do not guess file paths or unnecessarily scan the entire workspace.
- **AUTO Update INDEX:**
```bash
.venv/bin/python scripts/build_context_graph.py
```
