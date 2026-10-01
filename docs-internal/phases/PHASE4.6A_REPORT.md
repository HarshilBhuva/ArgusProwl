# PHASE 4.6A REPORT — CORE CONTEXT & INTELLIGENCE MODELS

## Executive Summary
Phase 4.6A establishes the minimal, deterministic data contracts for Threat Hunter's future **Context & Intelligence Layer**.

This phase is strictly **DATA CONTRACTS ONLY**. No threat intelligence APIs, network pollers, prevalence tracking logic, evidence fusion algorithms, detector score adjustments, databases, or UI components were introduced.

---

## 1. Audit Findings
Before adding any new models, we audited existing domain models in `app/models/`, `app/detection/`, `app/correlation/`, and `app/temporal/`:

- **Reused `Severity` Enum (`app.constants.severity`)**: Used as the canonical severity representation across `ContextualAssessment`, ensuring compatibility with `DetectionResult`, `NormalizedEvent`, and `Alert`.
- **Composed `DetectionResult` (`app.models.detection_result`)**: Preserved as the raw detection output. `ContextualAssessment` references `DetectionResult` via composition rather than duplicating rule, confidence, or evidence fields.
- **Reused Standard Python Dataclass & Typing Standards**: Used `@dataclass(frozen=True, slots=True)`, `UUID`, `datetime` (UTC enforced), `ipaddress.ip_address`, and explicit `to_dict()` / `from_dict()` serialization patterns matching existing models.
- **Reused `ProcessIdentity` & `NormalizedEvent`**: Audited to ensure `EntityContext` does not duplicate event telemetry envelopes, but instead provides a lightweight entity scope (host, process, network target, domain) for assessments.

---

## 2. New Data Contracts
The following minimal immutable data contracts were implemented in `app/models/context.py` and exported via `app/models/__init__.py`:

1. **`ThreatIntelVerdict` (Enum)**:
   - Values: `UNKNOWN`, `BENIGN`, `SUSPICIOUS`, `MALICIOUS`.
   - Includes case-insensitive `from_string()` factory method.
2. **`EvidenceType` (Enum)**:
   - Values: `SUPPORTING`, `CONTRADICTORY`.
   - Distinguishes evidence polarity for explainable risk adjustment.
3. **`EntityContext` (Dataclass)**:
   - Fields: `host`, `process_name`, `pid`, `username`, `src_ip`, `dst_ip`, `dst_port`, `domain`.
   - Validates IP address strings, port range `[0, 65535]`, and non-negative PIDs.
4. **`ThreatIntelReputation` (Dataclass)**:
   - Fields: `indicator`, `verdict`, `confidence`, `categories`, `source`.
   - Validates `confidence` in `[0.0, 1.0]`, non-empty strings, and tuple categories.
5. **`PrevalenceResult` (Dataclass)**:
   - Fields: `dest_host_count`, `process_dest_count`, `is_rare_destination`, `is_environment_wide`.
   - Validates non-negative counts and boolean prevalence flags.
6. **`FusionEvidence` (Dataclass)**:
   - Fields: `evidence_type`, `category`, `description`, `weight`, `metadata`.
   - Constrains `weight` magnitude strictly to `[-1.0, 1.0]`.
7. **`ContextualAssessment` (Dataclass)**:
   - Fields: `detection_result`, `final_confidence`, `severity`, `entity_context`, `supporting_evidence`, `contradictory_evidence`, `explanation`, `investigation_pivots`, `assessment_id`, `created_at`.
   - Validates `final_confidence` in `[0.0, 1.0]`, composition of `DetectionResult`, and enforces that `supporting_evidence` items are `SUPPORTING` and `contradictory_evidence` items are `CONTRADICTORY`.

---

## 3. Rejected & Deferred Proposals
The following concepts proposed in research were intentionally NOT implemented in Phase 4.6A to preserve architectural simplicity:

- **Stateful Prevalence Trackers / LRU Caches**: Deferred to Phase 4.6B (`EnvironmentPrevalenceTracker`).
- **Threat Intel API Clients / Polling Providers**: Deferred to Phase 4.6B (`ThreatIntelProvider` / `InMemoryThreatIntelProvider`).
- **Evidence Scoring Engine / Weight Aggregators**: Deferred to Phase 4.6C (`EvidenceFusionEngine`).
- **Graph Database Models / Entity Nodes / Edge Weighting**: Rejected permanently as per `ARCHITECTURE_GUARDRAILS.md`.
- **Dynamic Rule Engines / Sigma Converters**: Deferred to future roadmap.

---

## 4. Validation & Test Results
Unit test coverage was added in `tests/test_context_models.py` (22 unit tests):

- **Valid Construction**: Verified happy paths for all 7 contracts.
- **Boundary & Range Enforcement**:
  - `confidence = 0.0` and `1.0` passed; `< 0.0` or `> 1.0` raised `ValueError`.
  - `weight = -1.0` and `1.0` passed; `< -1.0` or `> 1.0` raised `ValueError`.
  - `dst_port = 0` and `65535` passed; `< 0` or `> 65535` raised `ValueError`.
  - `pid = 0` passed; `< 0` raised `ValueError`.
  - Valid IPv4 / IPv6 addresses passed; malformed strings raised `ValueError`.
- **Immutability Enforcement**: Verified that mutation attempts on frozen instances raise `FrozenInstanceError` or `AttributeError`.
- **Serialization Parity**: Verified complete `to_dict()` and `from_dict()` roundtrips across all contracts, including nested `ContextualAssessment`.

### Full Test Suite Execution:
```bash
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/pytest -q
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```
- **Total Tests**: 593 / 593 passed (571 existing + 22 new).
- **Compilation**: Clean.
- **Config & Health**: Valid and Healthy.
- **Git Diff**: Clean formatting.

---

## 5. Architecture Impact & Roadmap Preparation
These data contracts establish the clean foundation required for upcoming sub-phases:

- **Phase 4.6B (Prevalence & Threat Intel)**:
  `PrevalenceResult` and `ThreatIntelReputation` provide immutable return types for `EnvironmentPrevalenceTracker` and `ThreatIntelProvider`.
- **Phase 4.6C (Evidence Fusion Engine)**:
  `FusionEvidence`, `EvidenceType`, and `ContextualAssessment` enable `EvidenceFusionEngine` to ingest `DetectionResult` + context signals, compute adjusted confidence, and emit explainable assessments.
- **Phase 4.6D (C2 Intelligence Acceptance Test)**:
  Provides the structured contracts necessary to validate the end-to-end telemetry → detection → context → fusion → assessment pipeline.

---

## 6. Scope Confirmation
We explicitly confirm that **NO**:
- External threat intelligence APIs or network clients
- Evidence scoring or risk adjustment logic
- Modifications to existing beaconing/scan detectors or scoring rules
- Databases, graph models, or ORMs
- Web UI, REST endpoints, or background workers
- Machine learning or non-deterministic models

were introduced in Phase 4.6A.

## Related Documents

- [[Architecture]]
- [[PHASE4.6D_HARDENING_REPORT]]
- [[PHASE4.6C_REPORT]]
- [[PHASE4.6_RESEARCH]]
- [[PHASE4.6D_REPORT]]
- [[PHASE4.6B_REPORT]]
- [[ARCHITECTURE_GUARDRAILS]]
