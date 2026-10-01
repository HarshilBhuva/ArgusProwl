# Graphify Phase 7.7 Refresh Report
**Date**: 2026-09-20

## Run Details
* **Graphify Version**: `graphify 0.9.53`
* **Command Executed**: `graphify extract . --code-only --force` followed by `graphify cluster-only . --no-viz`
* **Graph Generation Result**: 9895 nodes, 22666 edges, 328 communities (AST only, skipping non-code files and LLM semantics to ensure a clean structural representation).

## Inspection and Relationships
The graph accurately models the Phase 7.7 architecture. Inspected relationships around incident management:

1. **IncidentService central role**: 
   * `DecisionEngine` -> `IncidentService` [INFERRED, `uses`]
   * `IncidentService` -> `Incident` [INFERRED, `uses`]
   * `InvestigationTimelineService` -> `IncidentService` [INFERRED, `uses`]
   * `InvestigationContextService` -> `IncidentService` [INFERRED, `uses`]
   * `app/api/routes.py` -> `IncidentService` [EXTRACTED, `imports`]
2. **Missing/Indirect dependencies**: 
   * `IncidentService` -> `AlertSearchService`: No directed path exists directly between them, indicating good separation of concerns.
3. **Frontend isolation**: 
   * Frontend `useIncidents()` connects to `lib/api.ts` [EXTRACTED, `imports`] but AST-only extraction logically isolates frontend code from backend Python routes, reflecting the strict boundary between the two decoupled layers. HTTP references are not falsely linked as direct AST imports.

### Extracted vs Inferred Dependencies
* **Extracted Dependencies**: Graphify detects deterministic links such as `routes.py --imports--> IncidentService`.
* **Inferred Dependencies**: Graphify identifies usage-based references (e.g. `DecisionEngine` uses `IncidentService` based on method calls and signatures) which act as strong indicators of coupling during research, even if not represented as a static top-level import.

### High Fan-Out (God Nodes)
God-nodes query reveals the most coupled elements in the architecture, guiding impact areas for Phase 7.8:
1. `EntityBehaviorService` (415 edges)
2. `NormalizedEvent` (328 edges)
3. `Severity` (292 edges)
4. `DetectionResult` (285 edges)
5. `AlertQueue` (276 edges)

## Product Dependency Verification
Confirmed that Graphify is completely separated from the ArgusProwl product:
* **Source Code**: No `graphify` imports or text in `app/`, `tests/` or `frontend/`.
* **Dependencies**: Not in `requirements.txt`, `pyproject.toml` (if present) or `package.json`.
* **Artifacts**: The `graphify-out/` folder is verified to be in `.gitignore`, ensuring generated artifacts remain purely local and isolated from git/release code.
* No product behavioral changes were required to run the refresh.

## Limitations
* Because the extraction was driven by AST (`--code-only`), indirect REST endpoints aren't directly linked to UI query calls (which is correct for code graphs, but requires manual semantic awareness).
* 1 file (`frontend/src/pages/AttckPage.tsx`) had minor syntax problems identified during extraction, partially extracted.

## Related Documents

- [[Architecture]]
- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
