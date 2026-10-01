# CURRENT STATE — Threat Hunter

## Phase & Metrics
- **Current Accepted Phase**: 7.8 (Telemetry Evidence Investigation)
- **Current Active Phase**: Phase 7.8 — Completed
- **Test Suite Status**: 2516 / 2516 passed (100% pass rate)

## High-Level Runtime Pipeline
```
Collector
  ↓
Parser
  ↓
NormalizedEvent
  ↓
FeatureExtractor
  ↓
DetectionManager (Detectors & Temporal Engine)
  ↓
DetectionResult (Structured Evidence)
  ↓
DecisionEngine (Correlation, Deduplication & Severity)
  ↓
AlertManager
  ├── AlertQueue (DI singleton, operational view)
  └── Providers (Console / JSON)
```

## Implemented Capabilities
- **Ingestion & Normalization**: Multi-telemetry support for Zeek (`conn.log`), Sysmon, Auditd, Suricata, and Windows Event Logs into standardized `NormalizedEvent` schemas.
- **Temporal & Beaconing Analytics**: Bounded in-memory sliding window state tracking, FFT/autocorrelation periodicity scoring, host isolation `(src_ip, dst_ip, dst_port)`, duplicate event protection, and score saturation prevention.
- **Detection & Evidence Contract**: Structured evidence lists (`field`, `observed`, `condition`) and analyst-friendly text explanations produced directly by detectors.
- **Replay Pipeline**: Semantic equivalence between live ingestion and historical log replay.
- **Alert Management**: Fingerprint-based deduplication, sliding window correlation, severity normalization, and pluggable provider dispatch.
- **Alert Filtering & Sorting**: Operational filtering and deterministic sorting of alerts (Phase 4.7.5B).
- **Alert Queue & Workflow**: Bounded in-memory alert queue with minimal analyst workflow operations (Phase 4.7.5C).
- **Alert Queue DI Integration & Operational Views**: AlertQueue registered as DI singleton; AlertManager receives queue through DI; queue-full does not block provider delivery; operational view APIs (`list_alerts`, `acknowledge_alert`, `close_alert`); queue statistics (Phase 4.7.6).
- **Entity-Centric Incident Foundation**: Optional `Alert.incident_id` field for incident association; `EntityCorrelationService` for deterministic alert grouping by entity dimensions; `IncidentService` for incident lifecycle management (Phase 4.8.1).
- **DecisionEngine Incident Integration**: Automatic incident creation and alert association based on deterministic entity grouping; DI container wiring; replay isolation preserved (Phase 4.8.2).
- **AlertQueue Entity-Centric Queries**: `list_by_entity()` and `list_by_incident()` methods for operational entity and incident views; canonical entity-key via EntityCorrelationService; DI wiring (Phase 4.8.3).
- **Replay Integration / Evaluation Isolation**: Replay supports incident-aware execution through constructor-injected isolated services; guarantees no state leakage to live system (Phase 4.8.4).
- **Final Validation & Documentation**: All Phase 4.8 invariants verified; critical bug fixed (dead code in DecisionEngine); comprehensive architecture documentation produced (Phase 4.8.5).
- **Cross-Detector Correlation**: Minimal cross-detector correlation primitive implemented via `CrossDetectorCorrelator`; bounded in-memory state with configurable timespan and grouping; YAML rule support; hardened against feedback loops, replay contamination, and state leaks; 42 hardening tests added; 1273 total tests passing (Phase 4.9.6).
- **Rare-Value Detection**: Post-observation count semantics with atomic count updates; first-seen vs. rare detection; bounded state with LRU eviction; 1488 total tests passing (Phase 5.0.5).
- **Evidence and Hardening**: Bounded deterministic evidence contracts; metrics integration through existing `MetricsCollector` mechanism; 22 new focused tests; 1506 total tests passing (Phase 5.0.6).
- **Analyst Query Hardening**: Read-only query service for behavioral lookups; input validation and bounds; decision-neutral; 58 focused tests; 1766 total tests passing (Phase 5.1.9).
- **Analyst Context Hardening**: Append-only annotation service with tombstone support; untrusted human-provided context; bounded inputs; decision isolation; separate SQLite database for audit trail; tombstoning frees capacity; 83 focused tests; 1849 total tests passing (Phase 5.2).
- **Unified Alert Search Service**: `AlertSearchService` merges alerts from `AlertQueue` (live) and `AlertPersistence` (historical) into a single bounded, deterministic search API; correct search-limit semantics (final limit after filtering and merge); canonical `entity_key` via `EntityCorrelationService`; explicit conflict resolution (DEGRADED on payload conflict, AVAILABLE on lifecycle-only differences); bounded intermediate collections; read-only guarantee; 43 focused tests; 2040 total tests passing (Phase 5.5).
- **ATT&CK Replay Service**: `AttckReplayService` provides deterministic replay semantics with two explicit modes: historical replay (preserves original ATT&CK version from stored observations, fails-closed when version unavailable) and current-semantic replay (re-enriches using active snapshot, explicitly identifies as current-semantic). Never mutates original alert. Explicit degraded/unavailable status for all failure cases. 55 focused tests; 2263 total tests passing (Phase 6.6).
- **Single-Process Local Product**: `scripts/start` launches one Python process on `127.0.0.1:8080` that serves both FastAPI backend and React production frontend from `frontend/dist/`. SPA fallback routes unknown UI paths to `index.html`; `/api/*` returns JSON 404; `/assets/*` serves static files with path-traversal protection. Missing `frontend/dist/` causes startup to fail closed. FastAPI app factory validates frontend build before mounting routes. 22 new tests added (Phase 7.1).
- **Incident API & UI Integration**: Implemented full backend API endpoints for `GET /incidents`, `GET /incidents/{id}`, and `POST /incidents/{id}/close`. Corresponding UI components built for an `IncidentsPage` and links added to the `AlertDetailPage`. Includes dynamic UI correlation and API validation with proper DI configuration and lifecycle endpoints (Phase 7.2).
- **Incident Investigation Hardening**: `Incident.alert_ids` is `tuple[UUID, ...]` internally and serialized to strings only at the API boundary. `IncidentService.update_status` is the authoritative lifecycle path (`OPEN` → `INVESTIGATING` → `RESOLVED` → `CLOSED`; `CLOSED` is terminal). `/api/v1/incidents/{id}/alerts` delegates to `AlertSearchService`. Analyst UI covers incident list, detail, constituent alerts, timeline, annotations, and lifecycle actions. Incidents remain process-local (in-memory LRU). Graphify is development/research-only and is not a product dependency (Phase 7.7).

## Architectural Direction
- Focus on building an **analyst-focused intelligence and context layer** (explainable evidence, correlation, context) rather than attempting to cover all ATT&CK TTPs internally.

## Known Limitations & Exclusions
- External threat intelligence integration deferred to future phases.
- Broad ATT&CK matrix coverage is explicitly out of scope.
- Machine Learning (ML) models are not part of current architecture.
- Sigma / YARA rule engines remain future work unless specifically requested.
- Incidents are process-local (in-memory LRU); they are not persisted across restarts. This is intended for Phase 7.7.
- Graphify is a development/research tool only. Its output (`graphify-out/`) is gitignored and must not appear as a product dependency.

## Maintenance Protocol
At the end of each accepted phase, update only the metrics, active phase, and material changes in this document. Detailed phase logs belong in `PHASE*_REPORT.md` files.

## Related Documents

- [[Architecture]]
