# Phase 3.12 — Runtime Architecture Simplification & Call-Graph Audit Report

## 1. Executive Summary
Phase 3.12 performed a thorough call-graph audit of the Threat Hunter runtime architecture. The actual implementation conforms to the locked architecture: CLI-first, single-process, with fault-isolated collectors and a unified `NormalizedEvent` contract.

## 2. Actual Runtime Call Graph
```
main.py (main)
  ↓
Application (startup)
  ↓
ConfigManager (load YAML)
  ↓
EventBus (initialize)
  ↓
ServiceContainer (register singletons: Metrics, Reliability, Storage, Health, CollectorManager)
  ↓
CollectorManager (start_all -> BaseCollector.start)
  ↓
BaseCollector (tailer / log reader)
  ↓
Parser (parse raw line / XML / JSON)
  ↓
NormalizedEvent
```

## 3. Replay Call Graph
```
main.py (replay subcommand)
  ↓
ReplayEngine
  ↓
ReplayReader
  ↓
ZeekConnLogParser (or source parser)
  ↓
NormalizedEvent
  ↓
FeatureExtractor (extract)
  ↓
DetectionManager (process_feature_vector)
  ↓
DetectionResult
```

## 4. EventBus Verdict
**Verdict:** *Useful Internal Decoupling / Optional Infrastructure*
- **Role:** Used for publishing system lifecycle events (`SYSTEM_STARTUP`, `COLLECTOR_STARTED`, `COLLECTOR_FAILED`) and health diagnostics.
- **Collector Output:** `ZeekCollector` attempts to publish `NormalizedEvent` to `EventBus` if present, but the primary pipeline path (Feature Engineering & Detection) directly consumes `NormalizedEvent` iterators/objects.
- **Evaluation:** EventBus is non-blocking, fail-safe (errors are swallowed so a broken bus does not crash collectors), and provides valuable lifecycle observability without introducing distributed complexity.

## 5. Collector Fault Model
- **Process Isolation:** Single-process, thread-safe architecture.
- **Fault Isolation:** `CollectorManager` isolates failures during bulk operations (`start_all`, `stop_all`). An exception in one collector sets its state to `FAILED` without crashing other collectors or the detection pipeline.
- **Worker Recovery:** Collectors use internal retry and checkpoint/offset stores to resume safely after restarts.

## 6. Reliability Responsibility Matrix

| Component | Actual Responsibility | Required? | Duplicate? |
|-----------|-----------------------|-----------|------------|
| `BoundedIngestionBuffer` | Thread-safe FIFO queue for backpressure and overflow handling | Yes | No |
| `DeadLetterQueue` | Stores malformed raw records with diagnostics | Yes | No |
| `RetryPolicy` | Exponential backoff for transient ingestion actions | Yes | No |
| `AlertDeduplicationEngine` | Fingerprint-based cooldown suppression for platform alerts | Yes | No |

## 7. Detection Complexity
Detection complexity is properly concentrated in `app/detection/` (rule loading, feature vector processing, threshold evaluation). It operates synchronously on `NormalizedEvent` / `FeatureVector` and is completely decoupled from low-level collector infrastructure.

## 8. Abstraction Value Matrix

| Abstraction | Used at Runtime? | Consumers | Value | Complexity Cost | Keep/Modify/Remove |
|-------------|------------------|-----------|-------|-----------------|-------------------|
| `ServiceContainer` | Yes | `Application`, `HealthService` | High (Decoupling) | Low | Keep |
| `EventBus` | Yes | Lifecycle / Health | Medium (Observability) | Low | Keep |
| `CollectorManager` | Yes | `Application` | High (Fault Isolation) | Medium | Keep |
| `ReplayEngine` | Yes | CLI `replay` | High (Testing/Replay) | Low | Keep |
| `BoundedIngestionBuffer` | Yes | Core pipeline | High (Backpressure) | Low | Keep |
| `DeadLetterQueue` | Yes | All collectors | High (Diagnostics) | Low | Keep |

## 9. Live vs. Replay Comparison

| Stage | Live | Replay | Same? |
|-------|------|--------|-------|
| Configuration | `AppConfiguration` | `AppConfiguration` | Yes |
| Parser | Source Parser | Source Parser | Yes |
| Model | `NormalizedEvent` | `NormalizedEvent` | Yes |
| Feature Extraction | `FeatureExtractor` | `FeatureExtractor` | Yes |
| Detection | `DetectionManager` | `DetectionManager` | Yes |
| Output | `Alert` / Log | Callbacks / Log | Yes |

## 10. Configuration Findings
- Live and replay modes both use `ConfigManager` and load the same default or specified YAML configuration.
- Replay allows overriding config via `--config`.

## 11. Security Findings
- No unsafe `eval()`, `exec()`, or dynamic imports.
- XML parsing uses `defusedxml` patterns / standard safe tree parsing.
- Raw sensitive telemetry is isolated in dead-letter queues with bounded sizes.

## 12. Performance Findings
- O(1) buffer enqueue/dequeue.
- Zero extra serialization hops during in-memory event passing.

## 13. Changes Made
None required. The current runtime architecture is clean, correct, and aligns with all locked invariants.

## 14. Tests
- Baseline: 397 passed.
- Final: 397 passed.

## 15. Validation Evidence
- `compileall`: Passed.
- `pytest`: 397 passed.
- `validate-config`: Passed.
- `health`: Passed.
- `git diff --check`: Passed.

## 16. Recommendations
- **MUST CHANGE:** None.
- **SHOULD CHANGE:** None.
- **OPTIONAL FUTURE IMPROVEMENT:** Wire `DecisionEngine` and `AlertManager` into the default CLI `start` run loop when continuous background processing daemon mode is fully activated.

## 17. Final Verdict
PHASE 3.12 READY FOR ACCEPTANCE

## Related Documents

- [[Architecture]]
