# ARCHITECTURE GUARDRAILS — Threat Hunter

## Architectural Philosophy

Threat Hunter prioritizes explicit, maintainable, and inspectable code over abstract frameworks:

```
simple  →  explicit  →  testable  →  bounded
```

Avoid introducing complex paradigms unless explicitly required and justified:
```
generic  →  extensible  →  abstract  →  distributed  (AVOID)
```

## Guardrails & Non-Negotiable Rules

### 1. Prefer Existing Components
Before proposing or adding new infrastructural abstractions:
- Prove that the existing pipeline (`Collector` -> `Parser` -> `DetectionManager` -> `DecisionEngine` -> `AlertManager`) cannot fulfill the requirement.
- **Do NOT introduce**:
  - Custom EventBus or EventDispatcher frameworks (removed in Phase 4.2S for simple queue-based processing).
  - Plugin architecture frameworks or dynamic loading abstractions (removed in Phase 4.2S).
  - Generic retry policy frameworks.
  - Distributed message brokers or multi-node worker systems.
  - Unused generic interfaces (`EnrichmentProvider`, `Reporter`, `RuleEngine`).

### 2. Separation of Pipeline Concerns
- **Ingestion & Parsers (`app/collectors/`, `app/parsers/`)**: Responsible solely for reading raw telemetry and converting it into normalized `NormalizedEvent` dataclasses.
- **Feature Engineering (`app/feature_engineering/`)**: Computes statistical aggregations and feature vectors.
- **Detection (`app/detection/`, `app/temporal/`)**: Evaluates behavioral rules and temporal patterns. Produces `DetectionResult` objects with structured evidence. Detection components **never** generate alerts directly.
- **Decision Engine (`app/decision_engine/`)**: Owns correlation, deduplication, severity mapping, and alert synthesis. Is the **only** component authorized to instantiate `Alert` domain objects.
- **Alerting (`app/alerting/`)**: Dispatches generated `Alert` objects to configured output providers (Console, JSON, Webhooks).

### 3. Bounded State Management
- All stateful components (e.g., `TemporalEngine`, `TemporalBucket`, sliding windows) must enforce explicit bounds:
  - Bounded memory key capacity (`max_keys`, e.g., 10,000 buckets).
  - Bounded per-bucket observation count (`max_obs`, e.g., 1,000 observations).
  - Automatic time-based expiration (`window_duration`, e.g., 3600s sliding window purge).

### 4. Identity & Boundary Isolation
- Correlation and temporal state tracking **must** maintain strict boundary isolation:
  - Bucket keys must incorporate source host identity: `(src_ip, dst_ip, dst_port)`.
  - Process-network correlation must preserve process identity: `(host_id, process_name, process_id)`.
  - Never merge events across distinct source hosts into shared state buckets.

### 5. Semantic Live/Replay Parity
- Replay processing must execute identical parser, detection, and correlation code paths as live execution.
- Offline replay must yield semantically identical `DetectionResult` and `Alert` structures.

### 6. Contextual Decisioning Contract
- `DecisionEngine` must consume `ContextualAssessment` for severity normalization without re-running fusion scoring.
- `Alert` contextual fields (`assessment_id`, `detector_confidence`, `contextual_confidence`, etc.) must be preserved and serialized correctly.
- Alert deduplication identity must remain independent of contextual scores.
- Live and replay processing paths must use identical assessment → decision logic.
- **Alert Priority** is an operational ordering signal derived solely from the final `Alert.severity`. It is NOT a confidence or risk score. Priority must not participate in alert fingerprint identity.

## Related Documents

- [[Architecture]]
