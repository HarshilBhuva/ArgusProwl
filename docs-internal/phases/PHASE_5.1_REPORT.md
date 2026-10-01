# Phase 5.1 — Entity Behavior Next-Capability Research & Architecture

**Date:** 2026-09-03  
**Status:** COMPLETE  
**Recommendation:** Entity Behavior Summaries

---

## 1. Executive Summary

After inspecting the completed Phase 5.0.x entity-behavior capability and evaluating candidate next capabilities against the project's architectural guardrails, **Entity Behavior Summaries** is recommended as the highest-value next capability. It directly answers the analyst's primary question—"What is normal for this entity?"—by aggregating existing bounded profile data into actionable, deterministic summaries. It introduces **zero new state**, **zero new risk**, and **zero architectural changes** beyond a read-only aggregation layer.

---

## 2. Architecture Inspection Summary

### Completed Capabilities (Phases 5.0.1–5.0.6)

| Capability | Status | Key Components |
|------------|--------|----------------|
| First-seen detection | ✅ Complete | `EntityBehaviorDetector`, `EntityBehaviorService` |
| Rare-value detection | ✅ Complete | Post-observation count semantics, LRU eviction |
| Bounded entity profiles | ✅ Complete | `EntityBehaviorProfile`, `BoundedValueSet` |
| Deterministic evidence | ✅ Complete | Structured evidence contracts, SHA-256 hashing |
| Replay/live parity | ✅ Complete | Semantic equivalence verified |
| Operational metrics | ✅ Complete | Counter registration via `MetricsCollector` |
| Contextual assessment | ✅ Complete | `ContextualIntelligenceService`, evidence fusion |
| Alert lifecycle | ✅ Complete | `AlertQueue`, lifecycle states, workflow ops |
| Incident correlation | ✅ Complete | `EntityCorrelationService`, `IncidentService` |
| Cross-detector correlation | ✅ Complete | `CrossDetectorCorrelator`, bounded sequences |

### Existing Infrastructure Available for Reuse

| Component | Reuse Potential |
|-----------|-----------------|
| `EntityBehaviorService` | Profile data source for summaries |
| `EntityBehaviorProfile` | Observation counts, maturity, timestamps |
| `BoundedValueSet` | Distinct value enumeration |
| `EntityCorrelationService` | Entity key computation for grouping |
| `MetricsCollector` | Summary generation metrics |
| `DetectionResult` evidence contract | Summary evidence format |

---

## 3. Candidate Capability Evaluation

### 3.1 Ranking Matrix

| Capability | Analyst Value | Complexity | State Risk | FP Risk | Security Risk | Arch Fit |
|------------|---------------|------------|------------|---------|---------------|----------|
| **Entity Behavior Summaries** | HIGH | LOW | NONE | NONE | NONE | EXCELLENT |
| Baseline Deviation | HIGH | MEDIUM | LOW | MEDIUM | LOW | GOOD |
| ATT&CK Context | MEDIUM | LOW | NONE | NONE | NONE | GOOD |
| Suppression/Tuning | MEDIUM | LOW | LOW | LOW | LOW | GOOD |
| Detection Explainability | MEDIUM | LOW | NONE | NONE | NONE | GOOD |
| Analyst Feedback | HIGH | MEDIUM | MEDIUM | LOW | MEDIUM | MEDIUM |

### 3.2 Detailed Analysis

#### Entity Behavior Summaries (RECOMMENDED)
- **Value:** Directly answers "What does this entity normally do?" — the #1 analyst question
- **Complexity:** LOW — pure read aggregation of existing bounded profiles
- **State Risk:** NONE — no new state, reads existing profile data
- **FP Risk:** NONE — deterministic aggregation, no detection logic
- **Security Risk:** NONE — read-only, no state mutation
- **Architectural Fit:** EXCELLENT — consumes existing `EntityBehaviorService` data

#### Baseline Deviation
- **Value:** HIGH — answers "Is this behavior unusual?"
- **Complexity:** MEDIUM — requires statistical aggregation (mean, std, percentiles)
- **State Risk:** LOW — bounded by existing profile infrastructure
- **FP Risk:** MEDIUM — baseline quality depends on observation window
- **Security Risk:** LOW — bounded state, deterministic calculations
- **Architectural Fit:** GOOD — builds on existing profiles but needs new aggregation logic

#### ATT&CK Context
- **Value:** MEDIUM — useful for reporting and categorization
- **Complexity:** LOW — metadata enrichment
- **State Risk:** NONE — no new state
- **FP Risk:** NONE — purely descriptive
- **Security Risk:** NONE
- **Architectural Fit:** GOOD — fits in rule metadata, no pipeline changes

#### Suppression/Tuning
- **Value:** MEDIUM — operational necessity for noise reduction
- **Complexity:** LOW — simple allowlist mechanism
- **State Risk:** LOW — bounded allowlist
- **FP Risk:** LOW — reduces noise
- **Security Risk:** LOW — operator-controlled
- **Architectural Fit:** GOOD — fits in decision engine

#### Detection Explainability
- **Value:** MEDIUM — improves analyst trust and understanding
- **Complexity:** LOW — text generation from existing evidence
- **State Risk:** NONE — no new state
- **FP Risk:** NONE — enhancement to existing output
- **Security Risk:** NONE
- **Architectural Fit:** GOOD — enhancement to evidence formatting

#### Analyst Feedback
- **Value:** HIGH — closes the detection loop
- **Complexity:** MEDIUM — needs feedback storage and impact mechanism
- **State Risk:** MEDIUM — feedback state management
- **FP Risk:** LOW — improves detection over time
- **Security Risk:** MEDIUM — feedback could be manipulated
- **Architectural Fit:** MEDIUM — needs new component for feedback storage

---

## 4. Capabilities NOT Recommended Yet

### 4.1 ML-Based Approaches
**Why not:** Violates bounded, deterministic, explainable design principle. Opaque models conflict with evidence contract requirements.

### 4.2 Universal Risk Scores
**Why not:** Explicitly excluded by architectural guardrails. Each detection should remain independent with its own confidence.

### 4.3 Generic Correlation Engines
**Why not:** Already have `CrossDetectorCorrelator` for bounded sequence correlation. Generic engines introduce unbounded state and complexity.

### 4.4 Graph Databases
**Why not:** Unnecessary complexity for current scale. In-memory bounded structures are sufficient and deterministic.

### 4.5 Distributed State
**Why not:** Violates bounded, process-local state principle. Adds operational complexity without immediate need.

### 4.6 Full SOAR Integration
**Why not:** Out of scope for current phase. Focus on detection and context layer first.

### 4.7 Unnecessary Query Languages
**Why not:** Over-engineering for current use case. Simple API calls are sufficient.

---

## 5. Recommended Capability: Entity Behavior Summaries

### 5.1 Problem Statement

Analysts need to understand what is "normal" for an entity before they can assess whether a detection is suspicious. Currently, the system detects first-seen and rare values but does not provide aggregated behavioral context. An analyst seeing a first-seen detection for `process_name=unknown_tool.exe` on `host01` has no context about whether this host typically runs many processes or just a few.

### 5.2 Analyst Use Case

**Scenario:** Analyst investigates a first-seen detection alert.

**Question:** "Is this normal for this entity?"

**Current Answer:** "We detected a first-seen value, but we don't know if this is unusual."

**Desired Answer:** "This host typically sees 50 distinct processes. This is the 51st distinct process observed in the current window, which is slightly above normal but not alarming."

### 5.3 Minimum Useful Data Model

```python
@dataclass(frozen=True, slots=True)
class EntityBehaviorSummary:
    """Aggregated behavioral summary for an entity+dimension combination."""
    
    entity_type: str
    entity_id: str
    dimension: str
    observation_count: int
    distinct_value_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    maturity: ProfileMaturity
    top_values: tuple[str, ...]  # Most frequently observed values (bounded)
    value_frequency: tuple[tuple[str, int], ...]  # (value, count) pairs (bounded)
    summary_text: str  # Analyst-friendly narrative
```

### 5.4 State Ownership

- **Owner:** `EntityBehaviorService` (existing)
- **No new state:** Summaries are computed on-demand from existing profile data
- **Bounded:** All summary fields respect existing profile bounds

### 5.5 Event-Time Semantics

- Summaries are computed at query time from current profile state
- No historical summary storage (stateless computation)
- Profile timestamps determine observation windows
- Deterministic: same profile state → same summary

### 5.6 Replay Semantics

- Summaries are deterministic given profile state
- Replay and live detection produce identical summaries for identical input
- No state leakage between replay runs (profiles are isolated)

### 5.7 Hard Memory/Cardinality Bounds

| Bound | Source | Value |
|-------|--------|-------|
| Max profiles | `EntityBehaviorService.max_profiles` | 100,000 |
| Max values per profile | `EntityBehaviorService.max_values_per_profile` | 1,000 |
| Max value length | `EntityBehaviorService.max_value_length` | 256 chars |
| Top values in summary | Configuration | 10 (bounded) |
| Value frequency in summary | Configuration | 10 (bounded) |

### 5.8 Configuration Surface

```yaml
entity_behavior:
  summaries:
    enabled: true
    max_top_values: 10
    max_frequency_entries: 10
    narrative_style: "concise"  # "concise" | "detailed"
```

### 5.9 Evidence/Explainability Contract

```json
{
  "field": "behavioral_summary",
  "observed": "Host typically sees 50 distinct processes; this is the 51st",
  "condition": "contextual"
}
```

**Narrative Examples:**

- **Low activity entity:** "Host `workstation01` typically observes 5 distinct processes. Current observation is within normal range."
- **High activity entity:** "Host `server01` typically observes 500 distinct processes. Current observation is within normal range."
- **Anomalous activity:** "Host `workstation01` typically observes 5 distinct processes. Current observation (51st distinct process) is 10x above normal."

### 5.10 Metrics

| Metric | Type | Description |
|--------|------|-------------|
| `entity_behavior_summary_generated` | Counter | Total summaries generated |
| `entity_behavior_summary_queries` | Counter | Total summary queries |
| `entity_behavior_summary_cache_hits` | Gauge | Cached summary hits (optional) |

### 5.11 Security Threats and Abuse Cases

| Threat | Mitigation |
|--------|------------|
| Profile poisoning via high-cardinality values | Bounded value sets with LRU eviction |
| Summary enumeration attacks | Bounded top_values and frequency_entries |
| Memory exhaustion via summary generation | Stateless computation, no summary storage |
| Information disclosure via summaries | Summaries only reflect observed data, no raw telemetry |

### 5.12 Implementation Boundary

**In Scope:**
- Summary computation from existing profile data
- Analyst-friendly narrative generation
- Bounded top-values enumeration
- Metrics integration
- Tests for determinism, bounds, and replay parity

**Out of Scope:**
- Summary persistence (stateless computation)
- Summary caching (compute on-demand)
- Historical summary trends (no storage)
- Cross-entity summary comparison (future phase)

---

## 6. Implementation Plan

### 6.1 Phase 5.1.1 — Core Summary Service

**Files to create/modify:**
- `app/behavior/entity_behavior_summary.py` — New summary data model
- `app/behavior/entity_behavior_service.py` — Add `get_summary()` method
- `app/metrics/` — Add summary metrics (reuse existing mechanism)

**Tests to add:**
- `tests/test_entity_behavior_summary.py` — Summary generation tests
- Determinism tests
- Boundedness tests
- Replay parity tests

### 6.2 Phase 5.1.2 — Integration with Detection Pipeline

**Files to modify:**
- `app/decision_engine/decision_engine.py` — Include summary in alert metadata
- `app/models/alert.py` — Add optional summary field

**Tests to add:**
- Integration tests for summary inclusion in alerts
- Replay equivalence tests

### 6.3 Phase 5.1.3 — Analyst-Facing Output

**Files to modify:**
- `app/alerting/console_provider.py` — Format summaries in output
- `app/alerting/json_provider.py` — Include summaries in JSON output

**Tests to add:**
- Output formatting tests
- Evidence contract tests

---

## 7. Verification Criteria

Before declaring Phase 5.1 complete:

```bash
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/pytest -q
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

**Expected Results:**
- All 1506 existing tests pass
- New summary tests pass (estimated +20 tests)
- Total: ~1526 tests passing
- Compileall clean
- Config valid
- Health check healthy
- No whitespace errors

---

## 8. Risk Assessment

| Risk | Likelihood | Impact | Mitigation |
|------|------------|--------|------------|
| Summary computation overhead | Low | Low | Stateless, bounded computation |
| Memory increase from summary fields | Low | Low | Bounded top_values and frequency_entries |
| Replay parity issues | Low | Medium | Deterministic computation from existing state |
| Test coverage gaps | Medium | Low | Comprehensive test plan included |

---

## 9. Conclusion

**Entity Behavior Summaries** is the highest-value next capability because it:

1. **Directly addresses analyst needs** — answers "is this normal?"
2. **Builds on existing infrastructure** — no new state, no new risk
3. **Is bounded and deterministic** — consistent with architectural principles
4. **Requires minimal implementation** — read-only aggregation layer
5. **Provides immediate value** — no new detectors or correlation primitives needed

The capability is ready for implementation in Phase 5.1.1 with clear boundaries, bounded state, and comprehensive test coverage.

PHASE 5.1 RESEARCH AND ARCHITECTURE COMPLETE — READY FOR REVIEW

## Related Documents

- [[Architecture]]
