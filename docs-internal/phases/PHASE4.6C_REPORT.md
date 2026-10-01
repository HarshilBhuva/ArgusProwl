# PHASE 4.6C REPORT — EXPLAINABLE EVIDENCE FUSION ENGINE

## Executive Summary
Phase 4.6C implements the deterministic, explainable `EvidenceFusionEngine` for Threat Hunter's **Context & Intelligence Layer**.

The fusion engine operates as an analytical reasoning layer above existing detectors. It combines raw `DetectionResult` objects with contextual signals (`EntityContext`, `PrevalenceResult`, `ThreatIntelReputation`) to calculate adjusted confidence scores, generate evidence-derived narratives, and produce bounded investigation pivots without altering underlying detector logic or live pipeline components.

---

## 1. Existing Architecture Audited & Reused Contracts
Prior to implementation, existing models and components were audited:

- **Reused Data Contracts (`app.models.context`)**:
  - `ContextualAssessment`: Immutable output contract composed of `DetectionResult`, `final_confidence`, `severity`, `entity_context`, `supporting_evidence`, `contradictory_evidence`, `explanation`, and `investigation_pivots`.
  - `FusionEvidence`: Immutable evidence items tagged with `EvidenceType` (`SUPPORTING` or `CONTRADICTORY`), `category`, `description`, `weight`, and `metadata`.
  - `ThreatIntelVerdict`, `PrevalenceResult`, `EntityContext`, `ThreatIntelReputation`.
- **Reused Severity Model (`app.constants.severity`)**:
  - `Severity` enum (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **Reused Base Detections (`app.models.detection_result`)**:
  - `DetectionResult` is preserved intact via composition inside `ContextualAssessment`. Original rule identity, base confidence, and detector evidence are not mutated or replaced.

---

## 2. All Fusion Scoring Weights Reference
Every scoring weight used by `EvidenceFusionEngine` is explicitly defined and statically configurable:

| Evidence Category | Signal Condition | Type / Polarity | Weight | Default Description Pattern |
|---|---|---|---|---|
| `detector` / `temporal` | Base detector match (`matched=True`) | Baseline | `0.0` (delta) | Base detector '{rule_id}' matched with confidence {confidence}. |
| `attribution` | Process & network correlation present | `SUPPORTING` | `+0.10` | Network activity was attributed to process '{process_name}' (PID {pid}). |
| `prevalence` | Rare destination in environment (`is_rare_destination=True`) | `SUPPORTING` | `+0.15` | Destination was observed on only {dest_host_count} host(s) in local environment. |
| `reputation` | Threat Intel `MALICIOUS` verdict | `SUPPORTING` | `+0.25 * conf` | Threat intelligence classifies indicator '{indicator}' as MALICIOUS (confidence: {conf}). |
| `reputation` | Threat Intel `SUSPICIOUS` verdict | `SUPPORTING` | `+0.10 * conf` | Threat intelligence classifies indicator '{indicator}' as SUSPICIOUS (confidence: {conf}). |
| `execution_context` | Script interpreter or flagged suspicious process | `SUPPORTING` | `+0.10` | Process '{process_name}' represents a script interpreter or suspicious execution context. |
| `prevalence` | Environment-wide destination (`is_environment_wide=True`) | `CONTRADICTORY` | `-0.40` | Destination is environment-wide, observed across {dest_host_count} hosts. |
| `infrastructure` | Recognized benign enterprise infrastructure/CDN | `CONTRADICTORY` | `-0.35` | Target '{indicator}' is recognized benign enterprise infrastructure. |
| `reputation` | Threat Intel `BENIGN` verdict | `CONTRADICTORY` | `-0.30 * conf` | Threat intelligence classifies indicator '{indicator}' as BENIGN (confidence: {conf}). |
| `execution_context` | Expected system process execution context | `CONTRADICTORY` | `-0.10` | Process '{process_name}' operates within expected system execution context. |

---

## 3. Evidence Fusion Algorithm (`app/intelligence/fusion.py`)

The engine computes contextual risk deterministically:

1. **Unmatched Handling**: If `detection_result.matched == False`, return a zero-confidence assessment with `severity=Severity.INFO` and empty evidence tuples.
2. **Base Detector Evidence**: Preserve raw detector confidence as `base_confidence`. Add a `FusionEvidence` item under category `detector` (or `temporal`) with `weight=0.0` to record baseline matching without double-counting.
3. **Contextual Delta Calculation**:
   $$\text{raw\_score} = C_{\text{base}} + \sum_{\text{sup}} w_i + \sum_{\text{con}} w_j$$
   where $w_i > 0$ and $w_j < 0$.
4. **Deterministic Clamping**:
   $$\text{final\_confidence} = \min\left(1.0, \max\left(0.0, \text{raw\_score}\right)\right)$$
5. **Severity Mapping**:
   - $\text{confidence} < 0.30 \implies \text{Severity.INFO}$
   - $0.30 \le \text{confidence} < 0.45 \implies \text{Severity.LOW}$
   - $0.45 \le \text{confidence} < 0.60 \implies \text{Severity.MEDIUM}$
   - $0.60 \le \text{confidence} < 0.85 \implies \text{Severity.HIGH}$
   - $\text{confidence} \ge 0.85 \implies \text{Severity.CRITICAL}$
6. **Deterministic Evidence Ordering**:
   Evidence lists are sorted strictly by category priority: `detector/temporal` (0), `attribution` (1), `prevalence` (2), `reputation/infrastructure` (3), `execution_context` (4), followed by alphabetical description tie-breaking.

---

## 4. Threat Intel & Unknown Handling Semantics
- **`MALICIOUS`**: Adds supporting evidence scaled by reputation confidence (`+0.25 * confidence`).
- **`SUSPICIOUS`**: Adds supporting evidence scaled by reputation confidence (`+0.10 * confidence`).
- **`BENIGN`**: Adds contradictory evidence scaled by reputation confidence (`-0.30 * confidence`).
- **`UNKNOWN`**: Score adjustment is strictly `0.0`. No supporting or contradictory weight is applied. The explanation explicitly records: *"No threat-intelligence verdict was available."*
- **Absence of Evidence**: Missing process context or missing TI lookups are never treated as malicious.

---

## 5. Explanation & Investigation Pivot Generation
- **Explanation**: Multi-sentence, evidence-derived narrative answering *WHY* the activity was evaluated, listing supporting and contradictory facts present, noting TI status, and concluding with final confidence and severity.
- **Investigation Pivots**: Actionable, bounded (2–5 items) analyst recommendations derived strictly from available context facts (e.g. process ancestry inspection for PIDs, command line argument decoding for script interpreters, environment host searches for target destinations, and DNS query history inspection).

---

## 6. Test Suite & Validation Results
A comprehensive unit test suite was implemented in `tests/test_evidence_fusion.py` (20 unit tests):

- `test_base_confidence_preserved`: Verifies base confidence preserved when no context is passed.
- `test_rare_destination_supporting`: Verifies +0.15 supporting weight for rare destinations.
- `test_environment_wide_destination_contradictory`: Verifies -0.40 contradictory weight for environment-wide destinations.
- `test_malicious_ti_supporting`: Verifies supporting weight scaling for `MALICIOUS` TI.
- `test_suspicious_ti_supporting`: Verifies supporting weight scaling for `SUSPICIOUS` TI.
- `test_benign_ti_contradictory`: Verifies contradictory weight scaling for `BENIGN` TI.
- `test_unknown_ti_no_adjustment`: Verifies `UNKNOWN` TI causes zero score change and records explicit explanation sentence.
- `test_process_attribution`: Verifies process attribution evidence generation.
- `test_expected_system_context`: Verifies contradictory execution context weight.
- `test_score_clamping_upper_and_lower`: Verifies clamping at 0.0 and 1.0.
- `test_severity_mapping_boundaries`: Verifies exact threshold boundaries for all 5 `Severity` levels.
- `test_evidence_polarity_guarantee`: Verifies `supporting_evidence` contains ONLY `SUPPORTING` items and `contradictory_evidence` contains ONLY `CONTRADICTORY` items.
- `test_evidence_ordering_deterministic`: Verifies deterministic category and description ordering.
- `test_explanation_generation`: Verifies evidence-derived explanation strings.
- `test_investigation_pivots`: Verifies 2–5 actionable investigation pivots.
- `test_conflicting_evidence_coexistence`: Verifies supporting and contradictory evidence coexist when rare destination and benign TI are both present.
- `test_input_immutability`: Verifies inputs are not mutated by `fuse()`.
- `test_non_matched_detection_result`: Verifies `matched=False` produces zero confidence and `Severity.INFO`.
- `test_benign_scenario_reduces_suspicion`: Verifies high base beacon confidence (0.85) is reduced to `Severity.INFO` (0.15) when environment-wide and benign TI apply.
- `test_suspicious_scenario_increases_suspicion`: Verifies combined supporting signals boost confidence to 1.0 (`Severity.CRITICAL`).

---

## 7. System Regression Verification

Ran full validation pipeline:
```bash
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/pytest -q
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

- **Baseline Tests**: 614 passed.
- **Final Test Suite**: 634 passed (614 existing + 20 new).
- **Compilation**: Clean (0 errors).
- **Config Validation**: Valid (`config/default.yaml`).
- **Health Check**: System Healthy.
- **Git Formatting**: Clean.

---

## 8. Explicit Non-Goals Confirmation
We explicitly confirm that **NO**:
- Modifications to `BeaconingDetector`, `TemporalEngine`, `CorrelationDetector`, `DetectionManager`, `DecisionEngine`, or `AlertManager`
- Modifications to existing detection thresholds or detector confidence calculations
- Network calls, DNS queries, or external threat intelligence HTTP clients
- Machine learning, probabilistic Bayesian models, or LLM prompts
- Graph databases, Elasticsearch/OpenSearch, or Redis
- UI components, REST APIs, or rule languages
- Modifications to live event processing pipeline loops

were introduced in Phase 4.6C.

---

## 9. Phase 4.6D Integration Plan
In **Phase 4.6D**, the `EvidenceFusionEngine` will be validated end-to-end via an offline acceptance test suite demonstrating the full telemetry ingestion $\to$ normalization $\to$ beaconing detection $\to$ prevalence tracking $\to$ threat intel lookup $\to$ evidence fusion $\to$ explainable assessment workflow.

## Related Documents

- [[Architecture]]
- [[PHASE4.6D_HARDENING_REPORT]]
- [[PHASE4.6A_REPORT]]
- [[PHASE4.6_RESEARCH]]
- [[PHASE4.6D_REPORT]]
- [[PHASE4.6B_REPORT]]
