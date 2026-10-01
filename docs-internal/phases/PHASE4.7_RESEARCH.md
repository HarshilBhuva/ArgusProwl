# PHASE 4.7 — CONTEXT-AWARE DECISIONING & ANALYST ALERT CONTRACT
## Research & Architecture Recommendation Report

**Status**: Research Complete  
**Date**: August 31, 2026  
**Scope**: Architecture for converting behavioral detections into contextual, explainable, analyst-useful decisions

---

## 1. Current Runtime Architecture

### 1.1 Data Flow (As of Phase 4.6D-H)

```
NormalizedEvent
    ↓
TemporalEngine.observe() + EndpointCorrelator.observe()
    ↓
FeatureExtractor.extract()
    ↓
DetectionManager.process_feature_vector() + BeaconingDetector.detect() + CorrelationDetector.detect()
    ↓
List[DetectionResult]
    ↓
For each DetectionResult:
    assessment = ContextualIntelligenceService.evaluate() ← GENERATED BUT NOT USED
    alert = DecisionEngine.process_detection_result(detection_result)
    alert_manager.send_alert(alert)
```

### 1.2 Pipeline Separation

| Stage | Input | Process | Output |
|-------|-------|---------|--------|
| **Detection** | NormalizedEvent | Behavioral rule evaluation | DetectionResult |
| **Enrichment** | DetectionResult + NormalizedEvent | Entity context extraction, prevalence lookup, TI reputation | ContextualAssessment |
| **Decision** | DetectionResult (only) | Severity normalization, deduplication | Alert |
| **Alerting** | Alert | Console/JSON dispatch | Security Event Stream |

### 1.3 Critical Current Limitation

The `ContextualAssessment` is computed in production (`app/core/application.py:_process_event`) but **NOT passed to DecisionEngine**. The DecisionEngine remains unaware of contextual signals despite their availability in the request scope.

---

## 2. Current Scoring Semantics

### 2.1 Detector Confidence (Beaconing Example)

**Definition**: Probability that observed behavior matches the rule's pattern.

**Calculation** (Beaconing Detector):
- Base Periodicity: up to $0.55 \times \text{periodicity\_score}$
- Observation Count: up to $0.15 \times \min(\text{count} / 30, 1.0)$
- Process Context: $+0.15$ if process_name present
- Network Context: $+0.10$ if direction == "outbound"
- Benign Service Discount: $-0.45$ (NTP), $-0.41$ (HTTP/HTTPS)
- Clamp to $[0.0, 1.0]$

**Range**: $[0.0, 1.0]$  
**Semantic**: "How confident are we the behavior matches the rule?"

### 2.2 Fusion Final Confidence (ContextualAssessment)

**Definition**: Recalculated confidence incorporating contextual weights from EvidenceFusionEngine.

**Weights Applied**:
- Process Attribution: $+0.10$
- Rare Destination: $+0.15$
- Malicious TI: $+0.25$
- Suspicious TI: $+0.10$
- Suspicious Process: $+0.10$
- Environment-Wide Destination: $-0.40$
- Benign Infrastructure: $-0.35$
- Benign TI: $-0.30$
- Expected System Process: $-0.10$

**Range**: $[0.0, 1.0]$ (clamped after summing)  
**Semantic**: "Given context, how suspicious is this activity?" (NOT YET USED)

### 2.3 Alert Severity (DecisionEngine)

**Definition**: Operational urgency assigned to an alert.

**Mapping** (Current Logic):
- If confidence < 0.3: Downgrade to `LOW`
- If confidence < 0.6 and severity ∈ {HIGH, CRITICAL}: Downgrade to `MEDIUM`
- Otherwise: Use original severity

**Range**: Severity enum (INFO, LOW, MEDIUM, HIGH, CRITICAL)  
**Semantic**: "How urgent is this for the analyst?"

### 2.4 Problem: Multiple Scoring Systems

Three independent scoring tiers exist without clear semantic boundaries:

```
Detector Confidence
    (What is the behavioral pattern confidence?)
    ↓
    [NOT USED BY DECISION ENGINE]
    ↓
Fusion Final Confidence (Unused)
    (Given context, how suspicious is this?)
    ↓
    [NOT USED BY DECISION ENGINE]
    ↓
Alert Severity
    (How urgent is this for the analyst?)
```

**Risks**:
1. Semantic confusion: What does each score mean?
2. Double scoring danger: If fusion confidence replaces detector confidence directly, conflicts arise
3. Lost signal: Contextual assessment is computed but never influences alerting
4. Analyst confusion: No clear explanation of why alert was prioritized

---

## 3. Current Alert Contract

### 3.1 Alert Model (`app/models/alert.py`)

```python
@dataclass(frozen=True, slots=True)
class Alert:
    title: str
    description: str
    severity: Severity
    source: str
    alert_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    tags: tuple[str, ...] = ()
    metadata: dict[str, object] = field(default_factory=dict)
    schema_version: int = 1
```

**Metadata Contains**:
- `rule_id`
- `event_id`
- `result_id`
- `confidence` (from DetectionResult)
- `evidence` (from DetectionResult)

**What is Missing**:
- No `supporting_evidence` from ContextualAssessment
- No `contradictory_evidence` from ContextualAssessment
- No `entity_context` (process, network, user attribution)
- No `investigation_pivots` (recommended next investigation steps)
- No `final_confidence` (contextual assessment result)
- No `explanation` of why alert was prioritized
- No reference to ContextualAssessment

### 3.2 ContextualAssessment (Available but Unused)

```python
@dataclass(frozen=True, slots=True)
class ContextualAssessment:
    detection_result: DetectionResult
    final_confidence: float = 0.0
    severity: Severity = Severity.INFO
    entity_context: EntityContext | None = None
    supporting_evidence: tuple[FusionEvidence, ...] = ()
    contradictory_evidence: tuple[FusionEvidence, ...] = ()
    explanation: str = ""
    investigation_pivots: tuple[str, ...] = ()
```

**What it Contains**:
- Structured supporting & contradictory evidence with categories, weights, and descriptions
- Entity context (host, process, network, user identity)
- Contextual confidence recomputation
- Analyst-friendly explanations
- Recommended investigation pivots

**Current Status**: Generated in event processing loop but discarded after logging.

### 3.3 Deduplication Contract

**Current Logic** (AlertDeduplicationEngine):
- Fingerprint: SHA256(rule_id + src_ip) → 16-char hex
- Cooldown: 5 minutes (configurable)
- Scope: Rule + Source IP only
- No contextual awareness: Same signature with different destination treated identically

**Problem**: Cannot distinguish:
- Rare destination (HIGH priority) from environment-wide destination (LOW priority)
- With contextual evidence, same behavioral pattern has very different threat levels

---

## 4. Industry Research Findings

### 4.1 How Mature Systems Distinguish Detection from Risk

**Splunk Enterprise Security (RBA - Risk-Based Alerting)**:
- **Detection**: Rule matches → generates raw event/alert
- **Risk Scoring**: Contextual model assigns risk score based on:
  - Asset importance
  - User attributes
  - Threat intelligence
  - Environmental prevalence
  - Behavioral anomalies (UEBA)
- **Prioritization**: Analyst queue ordered by risk score, NOT detection confidence
- **Result**: 50-90% reduction in alert volume by filtering low-risk detections

**Elastic Security**:
- **Detection**: Rules evaluate against data → alerts when criteria met
- **Enrichment**: Via API lookup, field matching, asset databases
- **Noise Reduction**: Exceptions (explicit blocklists), Suppression (temporary muting), Snooze (analyst-driven)
- **No explicit risk tier mentioned**: Appears to rely on tuning + suppression rather than contextual re-scoring

**Microsoft Sentinel**:
- **Detection**: KQL rules against normalized data
- **Enrichment**: UEBA anomaly scoring, asset context via identity providers
- **Incident Management**: Alerts grouped into incidents for investigation
- **Focus**: Multi-signal correlation rather than single alert prioritization

**Key Pattern**: All mature platforms separate:
1. Detection (deterministic: rule matches or not)
2. Enrichment (contextual: what does the detection mean?)
3. Prioritization (operational: what should analyst see first?)

### 4.2 How Context is Represented

**Common Models**:
- **Asset Importance**: Critical assets → higher priority
- **Prevalence**: Rare activity → higher priority; environment-wide activity → lower priority
- **Reputation**: Malicious indicators → higher priority; benign indicators → lower priority
- **Behavioral Anomaly**: Deviation from user/entity norm → higher priority
- **Process Attribution**: Unexpected process execution → higher priority; expected system process → lower priority
- **MITRE ATT&CK Coverage**: Techniques known to be used by target adversaries → higher priority

**Threat Hunter Current Capabilities**:
- ✓ Prevalence tracking (EnvironmentPrevalenceTracker)
- ✓ Reputation (in-memory TI lookups)
- ✓ Process attribution (EntityContext extraction)
- ✗ Asset importance (not modeled)
- ✗ User behavior profiles (out of scope)
- ✗ MITRE mapping (explicitly deferred)

### 4.3 Contradictory Evidence Handling

**Industry Observation**: Mature systems represent evidence that **lowers** risk, not just raises it.

**Examples**:
- Periodic traffic from NTP port 123 = expected behavior
- Outbound HTTPS to CDN = likely benign
- Network activity from system account = expected system process
- Destination seen across 80% of environment = environment-wide, not suspicious

**Current Threat Hunter**:
- ✓ Contradictory evidence is generated by EvidenceFusionEngine
- ✓ Weights applied (e.g., `-0.40` for environment-wide, `-0.30` for benign TI)
- ✗ **NOT surfaced to alert** or used in deduplication
- ✗ Analyst cannot see why a high-confidence beacon was demoted to low-priority

### 4.4 Explainability to Analysts

**What Mature Platforms Provide**:
- Detection rule ID and match details
- Contextual signals that influenced prioritization
- Supporting evidence (why this is suspicious)
- Contradictory evidence (why this might be benign)
- Asset/user context for investigation
- Recommended pivot points (related entities, similar events)

**Current Threat Hunter**:
- ✓ Rule ID and description (DetectionResult)
- ✓ Structured evidence list (DetectionResult.evidence)
- ✗ No supporting/contradictory evidence breakdown
- ✓ Entity context extracted but NOT surfaced (EntityContext in assessment, not alert)
- ✓ Investigation pivots generated but NOT surfaced (in ContextualAssessment)
- ✗ No explanation of contextual adjustments applied

### 4.5 Deduplication Relative to Enrichment

**Industry Pattern**: Deduplication happens BEFORE OR ALONGSIDE enrichment, not after.

**Rationale**:
- Deduplication suppresses duplicate alerts from same detection
- Enrichment/contextual scoring happens PER ALERT (not batch)
- Analyst sees deduplicated alerts ranked by contextual priority

**Current Threat Hunter**:
- Alert deduplication happens in DecisionEngine AFTER detection
- Deduplication uses fingerprint (rule_id + src_ip)
- Contextual assessment is computed but NOT used in deduplication decision
- Same behavioral pattern with different contextual signals treated identically

### 4.6 Risk Scoring Without Double-Counting

**Industry Solution**: Clear semantic separation

```
Detector Confidence (0.0-1.0)
    = "How confident we detected the pattern?"
    = Used internally for rule tuning, threshold evaluation

Contextual Confidence (0.0-1.0)
    = "Given context, how suspicious is this?"
    = Combination of detector + contextual weights
    = NOT additive to detector confidence
    = Used for analyst prioritization

Alert Priority / Risk Score (0.0-1.0 or categorical)
    = "What order should analysts investigate?"
    = Contextual confidence + asset importance + other operational factors
    = Used for queue ordering
```

**Avoid**: Cascading scores where detector_conf + contextual_conf + alert_priority = potential triple-scoring.

---

## 5. Detection vs Contextual Assessment Distinction

### 5.1 What DetectionResult Represents

**Semantics**: "A behavioral pattern matched a security rule."

**Deterministic Properties**:
- `matched` (boolean): Rule threshold met or not
- `rule_id`: Which rule evaluated
- `evidence`: Observations supporting the match
- `confidence`: Statistical confidence in the pattern (detector-specific)
- `severity`: Default severity from rule definition

**Immutable Invariant**: DetectionResult never changes once created. It captures a single point-in-time detection.

### 5.2 What ContextualAssessment Represents

**Semantics**: "Why should we care about this detection in this environment?"

**Probabilistic Properties**:
- `final_confidence`: Contextual recomputation (detector confidence ± contextual weights)
- `entity_context`: Who/what/where attribution
- `supporting_evidence`: Facts that increase suspicion
- `contradictory_evidence`: Facts that decrease suspicion
- `investigation_pivots`: Where to look next
- `explanation`: Why confidence changed

**Dynamic Nature**: Same DetectionResult can produce different ContextualAssessments in different environments, times, or with different contextual data.

### 5.3 Core Distinction

```
DetectionResult
    "This activity matches a known suspicious pattern"
    (Detector's perspective: confident or not in the match)

ContextualAssessment
    "This detected activity is high-risk in our environment"
    (Analyst's perspective: given what we know, is this important?)
```

**NOT Redundant**: A high-confidence match in a benign context (e.g., NTP periodicity from a system service) can rightfully become a low-priority assessment.

---

## 6. Build vs Integrate vs Reuse Decision Matrix

### 6.1 Evaluation

| Component | Decision | Rationale |
|-----------|----------|-----------|
| **ContextualAssessment model** | **REUSE** | Already well-designed with supporting/contradictory evidence separation. Well-tested (Phase 4.6C). |
| **EvidenceFusionEngine** | **REUSE** | Deterministic scoring engine. Evidence combination logic is sound. Weights may be tuned later. |
| **EntityContext extraction** | **REUSE** | Already implemented. Correctly extracts process, network, user identity from available signals. |
| **DetectionResult contract** | **REUSE** | Immutable detection record. No changes needed. |
| **Alert model** | **EXTEND** | Must add fields to surface contextual assessment; consider backward compatibility. |
| **DecisionEngine** | **REFACTOR** | Must accept ContextualAssessment as input. Must make prioritization decisions based on contextual confidence. |
| **AlertDeduplicationEngine** | **REFACTOR** | May need to consider contextual signals in deduplication logic (or keep simple and rely on deduplication + alert suppression). |
| **TemporalEngine** | **REUSE** | Behavioral analysis independent of context. No changes needed. |
| **Security Onion integration** | **DEFER** | Phase 4.7 is internal architecture. Integration is Phase 4.8+ work. |
| **External threat intelligence** | **REUSE** | In-memory provider already stubbed. Real TI integration can be added later without architectural changes. |
| **MITRE ATT&CK mapping** | **DEFER** | Explicitly deferred. Not required for this phase. |
| **ML/LLM reasoning** | **DEFER** | Future enhancement. Current logic engine sufficient for explainability. |

---

## 7. Architecture Options Evaluation

### Option A: `DetectionResult → ContextualAssessment → Alert`

```
DetectionResult
    ↓
ContextualIntelligenceService.evaluate()
    ↓
ContextualAssessment (becomes primary input to DecisionEngine)
    ↓
DecisionEngine.process_assessment()
    ↓
Alert (surfaces supporting/contradictory evidence, pivots)
```

**Pros**:
- Single flow: Assessment is mandatory intermediate step
- Clear separation: Detection → Assessment → Alerting
- Minimal RefactoringNeeded: DecisionEngine takes Assessment instead of DetectionResult

**Cons**:
- Breaking change: DecisionEngine signature changes
- Must be careful not to lose original DetectionResult (needed for audit trail)
- Slightly more complex DecisionEngine logic

**Risk**: Medium. Clear path but requires refactor.

---

### Option B: `DetectionResult → Alert + ContextualAssessment (parallel)`

```
DetectionResult
    ↓
    ├→ DecisionEngine.process_detection_result()
    │       ↓
    │       Alert (current behavior)
    │
    └→ ContextualIntelligenceService.evaluate()
            ↓
            ContextualAssessment (enrichment sidecar, optional)
            ↓
            Alert.metadata["assessment"]
```

**Pros**:
- Backward compatible: No breaking changes
- Assessment is enrichment sidecar, not core decision path
- Can be added incrementally

**Cons**:
- ContextualAssessment still doesn't influence alert priority
- Analyst sees alert without contextual reasoning
- Duplicate scoring problem remains
- Does not solve the core architectural problem

**Risk**: Low implementation risk but does NOT address the root issue.

---

### Option C: `DetectionResult → ContextualAssessment → DecisionEngine → Alert`

(This is Option A with explicit three-stage pipeline)

**Same as Option A**, but with more visibility to the three-stage process.

**Pros**: Emphasis on separation of concerns.  
**Cons**: Same as Option A.

---

### Option D: `DetectionResult → DecisionEngine → Alert + ContextualAssessment`

```
DetectionResult
    ↓
DecisionEngine.process_detection_result()
    │
    ├→ Alert (current behavior)
    │
    └→ (internally)
        ContextualAssessment attachment
            ↓
            Alert.metadata["assessment"]
```

**Pros**:
- Minimal refactoring: DecisionEngine stays mostly the same
- Alert object unchanged (backward compatible)
- Assessment attached as metadata

**Cons**:
- Assessment computed inside DecisionEngine, tightly coupled
- ContextualAssessment still not influencing priority decision
- Mixing enrichment concerns inside decision engine

**Risk**: Low risk but architecturally weak.

---

### 7.1 Recommendation: **Option A** with modification

**Selected**: `DetectionResult → ContextualAssessment → DecisionEngine → Alert`

**Rationale**:
1. **Separation of Concerns**: Clear pipeline stages align with industry best practices.
2. **Explainability**: DecisionEngine has all context to explain why alert was prioritized.
3. **Testability**: Each stage independently testable (detection → assessment → decision).
4. **Backward Compatibility** (with care): DetectionResult remains unchanged; Alert must evolve to surface assessment.
5. **Future-Proof**: Foundation for contextual features (asset importance, user profiles, MITRE mapping).

**Modification**: Preserve original DetectionResult in ContextualAssessment for audit trail.

```python
ContextualAssessment(
    detection_result=detection_result,  # Original, unchanged
    final_confidence=...,               # Contextual recomputation
    supporting_evidence=...,
    contradictory_evidence=...,
    # ... rest of fields
)
```

---

## 8. Score Semantics Recommendation

### 8.1 Defined Semantic Hierarchy

```
detector_confidence [0.0-1.0]
    Definition: "How confident is the rule that this behavior matches the pattern?"
    Source: Detection engine (BeaconingDetector, etc.)
    Usage: Rule tuning, threshold evaluation, internal only
    Invariant: Never changes once DetectionResult created

contextual_confidence [0.0-1.0]
    Definition: "Given environmental context, how suspicious is this activity?"
    Source: EvidenceFusionEngine (detector_conf ± contextual_weights)
    Usage: ANALYST PRIORITIZATION (primary metric)
    Invariant: Deterministic for given context; same input → same output

alert_priority / risk_score (conceptual layer)
    Definition: "What order should analyst investigate this?"
    Source: DecisionEngine (contextual_confidence + operational factors)
    Usage: Queue ordering, SLA assignment
    Invariant: Can incorporate asset importance, user profiles, etc. (Phase 4.8+)
```

### 8.2 Scoring Audit Trail

**In Alert Metadata**:
```python
metadata = {
    "rule_id": detection_result.rule_id,
    "detector_confidence": detection_result.confidence,
    "contextual_confidence": assessment.final_confidence,
    "supporting_evidence_count": len(assessment.supporting_evidence),
    "contradictory_evidence_count": len(assessment.contradictory_evidence),
    "evidence_fusion_explanation": assessment.explanation,
    "investigation_pivots": assessment.investigation_pivots,
}
```

**Result**: Analyst (and future systems) can trace exactly:
- What rule matched
- How confident the detector was
- How confidence changed due to context
- Why the change occurred (specific evidence)
- Where to investigate next

### 8.3 Preventing Double-Scoring

**Explicit Rule**:
```
final_confidence
    = detector_confidence  (base)
    + SUM(supporting_weights) - SUM(contradictory_weights)  (contextual adjustment)

final_confidence = CLAMP(final_confidence, 0.0, 1.0)
```

**NOT**:
```
final_confidence = detector_confidence + contextual_confidence  (WRONG: double-scoring)
```

**NOT**:
```
final_confidence = detector_confidence * contextual_factor  (WRONG: multiplicative cascade)
```

**Validation**: EvidenceFusionEngine already implements CLAMP correctly.

---

## 9. False Positive Design & Strategy

### 9.1 Case Study: Beaconing Detector

#### Case A: Suspicious Periodic Traffic
```
Behavioral Signal:
    periodicity_score = 0.92 (very high)
    observation_count = 16
    observation_duration = 600s

Context:
    destination = 203.0.113.50
    process = svchost.exe
    destination_prevalence = rare (3 hosts in 5000-host environment)

Threat Intelligence:
    indicator = 203.0.113.50
    verdict = MALICIOUS
    confidence = 0.95

Assessment:
    detector_confidence = 0.65 (periodicity + volume)
    supporting_evidence:
        + Process attributed (svchost.exe)
        + Rare destination (3 hosts)
        + Malicious reputation (0.95)
    contradictory_evidence: (none)
    contextual_confidence = 0.65 + 0.10 + 0.15 + 0.24 = 0.95 (clamped)

Result: HIGH-PRIORITY ALERT ("Highly suspicious C2 beaconing")
```

#### Case B: Benign Periodic Activity
```
Behavioral Signal:
    periodicity_score = 0.85 (high)
    observation_count = 18
    observation_duration = 900s

Context:
    destination = 8.8.8.8 (Google DNS)
    process = explorer.exe
    destination_prevalence = environment-wide (4999 of 5000 hosts)

Threat Intelligence:
    indicator = 8.8.8.8
    verdict = BENIGN
    confidence = 1.0

Assessment:
    detector_confidence = 0.60 (periodicity + volume)
    supporting_evidence:
        + Process attributed (explorer.exe)
    contradictory_evidence:
        - Environment-wide destination (4999 hosts)
        - Benign infrastructure (Google)
        - Benign reputation (1.0)
    contextual_confidence = 0.60 + 0.10 - 0.40 - 0.35 - 0.30 = -0.35 → CLAMP(0.0)

Result: SUPPRESSED or LOW-PRIORITY ("Expected periodic activity from system process")
```

### 9.2 Key Strategy: Contradictory Evidence Must Be Explicit

**Wrong**:
```
Alert: "Beaconing detected from svchost.exe"
Severity: HIGH
(No mention of "destination is environment-wide DNS server")
```

**Right**:
```
Alert: "Periodic network traffic detected"
Severity: LOW
Supporting Evidence:
    - High periodicity (0.92)
    - Process attribution (svchost.exe)
Contradictory Evidence:
    - Destination is environment-wide (4999/5000 hosts)
    - Benign infrastructure classification (DNS)
    - Benign threat intelligence (Google)
Assessment: Likely expected periodic system activity
Investigation Pivots: Check process startup reason, compare against baseline
```

### 9.3 False Positive Suppression Mechanisms

1. **Primary**: Contextual confidence scoring (prevent alert generation)
2. **Secondary**: Alert exceptions (analyst-driven blocklists)
3. **Tertiary**: Alert suppression (temporary muting)
4. **Tertiary**: Deduplication (prevent duplicate flood)

**Phase 4.7 Focus**: #1 (Contextual scoring is architecture, others are tuning).

---

## 10. UNKNOWN Must Remain UNKNOWN

### 10.1 Explicit Semantic Rule

```
UNKNOWN Threat Intelligence ≠ BENIGN
UNKNOWN Threat Intelligence ≠ MALICIOUS
UNKNOWN is neutral; it is absence of evidence, not evidence of absence.
```

### 10.2 Current Implementation (Correct)

EvidenceFusionEngine logic:
```python
if reputation is None or reputation.verdict == ThreatIntelVerdict.UNKNOWN:
    # No evidence applied
    # No weight adjustment for UNKNOWN
```

Result: ContextualAssessment treats UNKNOWN indicators as neutral, not suspicious and not benign.

### 10.3 Analyst Communication

**For UNKNOWN indicators**:
- Do NOT apply supporting evidence weight (would create false positive)
- Do NOT apply contradictory evidence weight (would create false negative)
- DO surface in Alert metadata: "Indicator 203.0.113.50 not found in threat intelligence"
- Allow analyst to decide: investigate manually or dismiss

**Example**:
```
Alert: "Suspicious periodic traffic"
Severity: MEDIUM
Supporting Evidence:
    - High periodicity (0.92)
    - Rare destination (5 hosts)
Contradictory Evidence: (none)
Unknown Indicators:
    - Destination IP 203.0.113.50: No threat intelligence available
Assessment: Possible C2 but insufficient context. Manual investigation recommended.
```

---

## 11. Deduplication Implications

### 11.1 Current Design (Phase 4.6D)

**Fingerprint**: SHA256(rule_id + src_ip) → 16-char hex  
**Cooldown**: 5 minutes  
**Scope**: Rule + Source IP only

**Problem**: Cannot distinguish different contextual outcomes from same rule + source.

**Example**:
```
10:00 - svchost.exe connects to 203.0.113.50 (rare, malicious) → Alert 1, suppressed by cooldown
10:02 - svchost.exe connects to 203.0.113.50 (same periodicity) → SUPPRESSED (same fingerprint)
10:07 - svchost.exe connects to 203.0.113.50 (now outside cooldown) → Alert 2
```

### 11.2 Two Approaches

#### Approach 1: Keep Deduplication Simple (Recommended for Phase 4.7)

**Logic**:
- Deduplicate on rule_id + src_ip (current)
- Rely on ContextualAssessment confidence to differ
- Analyst sees high-priority + low-priority alerts as separate queue items due to severity
- Deduplication suppresses floods; contextual scoring handles false positives

**Rationale**: Deduplication's job is "suppress duplicate alerts", not "suppress low-priority alerts". Contextual scoring handles priority filtering.

#### Approach 2: Contextual Deduplication (Future Work)

**Logic**:
- Include contextual fingerprint component
- E.g.: SHA256(rule_id + src_ip + destination_prevalence + ti_verdict)
- Different contexts → different fingerprints → bypass cooldown
- But this is complex and may not be necessary

**Decision**: Proceed with Approach 1 for Phase 4.7. Revisit in Phase 4.8 if needed.

---

## 12. Backward Compatibility Implications

### 12.1 Changes Required

| Component | Change | Breaking? | Migration Path |
|-----------|--------|-----------|-----------------|
| **DetectionResult** | None | No | No change needed |
| **ContextualAssessment** | Surface in Alert | No | Optional enrichment |
| **Alert model** | Add optional fields | No | New fields optional |
| **DecisionEngine** | Accept Assessment | Yes | Deprecate old path gradually |
| **AlertManager** | No change | No | Works with enhanced Alert |

### 12.2 Compatibility Strategy

**Phase 4.7 Implementation**:
1. DecisionEngine.process_detection_result() accepts BOTH signatures:
   - `process_detection_result(detection_result)` → computes assessment internally (deprecated)
   - `process_detection_result(detection_result, assessment)` → uses provided assessment (new)
2. Alert fields remain backward compatible; new fields optional
3. Existing alerts still work; enhanced alerts include assessment metadata

**Phase 4.8 (Cleanup)**:
1. Remove deprecated signature
2. Assessment is mandatory input

**Existing Tests**:
- Continue to pass (Alert contract unchanged in observable behavior)
- New tests validate enhanced metadata

---

## 13. Security Onion Integration Considerations

### 13.1 Interface Points (Phase 4.8+)

Threat Hunter will eventually integrate with Security Onion. Current design supports:

1. **Detection Output to Elastic**: `Alert` objects serializable to JSON for Elastic ingestion
2. **Metadata Preservation**: Alert metadata preserves supporting/contradictory evidence for Kibana visualization
3. **Investigation Pivots**: Alert metadata includes `investigation_pivots` for analyst drill-down
4. **Audit Trail**: Detector confidence + contextual confidence allows Security Onion to explain alert

### 13.2 No Blocking Changes

Phase 4.7 architecture does NOT block Security Onion integration:
- Alert remains JSON-serializable
- Metadata is flexible and extensible
- Evidence structure aligns with SIEM conventions (field, observed, condition)

---

## 14. What Should NOT Be Changed in Phase 4.7

### 14.1 Stable Components (No Refactoring)

| Component | Why Not | Status |
|-----------|---------|--------|
| **DetectionResult contract** | Core immutable record; changing breaks all detectors | STABLE |
| **TemporalEngine** | Behavioral analysis independent of context | STABLE |
| **BeaconingDetector logic** | Detector thresholds are empirically tuned | STABLE |
| **CorrelationDetector logic** | Process-network correlation is detector domain | STABLE |
| **Deduplication model** | Simple fingerprint approach works; contextual enhancements are future work | STABLE |
| **Replay pipeline** | Semantics unchanged; lives/replay equivalence maintained | STABLE |

### 14.2 Out of Scope

| Item | Reason |
|------|--------|
| **MITRE ATT&CK Mapping** | Explicitly deferred; tactical coverage is not this phase's focus |
| **External TI Integration** | In-memory stubs sufficient; real TI is integration work (Phase 4.8+) |
| **ML Models** | Not part of current architecture; deterministic reasoning sufficient |
| **Asset Importance** | Out of scope; future enhancement (Phase 4.8+) |
| **User Behavior Profiles** | Out of scope; UEBA is future work |
| **Automated Response** | Out of scope; analyst-focused in Phase 4.7 |
| **Case Management** | Out of scope; separate from alert pipeline |

---

## 15. Proposed Implementation Sequence

### Phase 4.7 Implementation (Sub-phases)

#### 4.7.1: Extend Alert Model
- Add optional fields: `assessment_id`, `contextual_confidence`, `investigation_pivots`
- Preserve backward compatibility (all optional)
- Tests: Backward compat + new field serialization

#### 4.7.2: Refactor DecisionEngine
- Change signature: `process_detection_result(detection_result, assessment)`
- Use `assessment.final_confidence` for severity mapping
- Surface assessment metadata in Alert.metadata
- Tests: Existing tests still pass; new tests validate assessment usage

#### 4.7.3: Refactor Application Event Loop
- Pass assessment to DecisionEngine: `alert = decision_engine.process_detection_result(result, assessment)`
- Tests: E2E pipeline produces alerts with assessment metadata

#### 4.7.4: Implement Backward Compatibility Layer
- Optional: Provide deprecated method for test compatibility
- Gradual migration path for external callers
- Tests: Both old and new paths produce equivalent alerts

#### 4.7.5: Test Suite Expansion
- Unit tests: Assessment influence on severity mapping
- Integration tests: Detection → Assessment → Alert with contextual data
- Replay tests: Live/replay equivalence maintained

#### 4.7.6: Documentation
- Update DETECTION_DESIGN.md with new alert contract
- Update ARCHITECTURE_GUARDRAILS.md with assessment pipeline
- Example: Beaconing case A vs case B

---

## 16. Risks & Mitigations

| Risk | Impact | Probability | Mitigation |
|------|--------|-------------|-----------|
| Alert signature incompatibility | Downstream systems expect specific format | Medium | Maintain backward compat; extend optional fields |
| Contextual assessment overhead | Pipeline latency increase | Low | EvidenceFusionEngine is deterministic O(n) |
| Test failures on refactoring | Regressions in alert semantics | Medium | Comprehensive test suite; replay verification |
| Double-scoring confusion | Analysts misunderstand "confidence" metrics | Medium | Clear documentation; audit trail in metadata |
| Missing contextual data | Assessment computed without sufficient TI/prevalence | Low | Graceful degradation (UNKNOWN = neutral); alert still generated |
| Breaking change to DecisionEngine | Tests/callers expect old signature | Medium | Deprecation period; both signatures supported initially |

---

## 17. Explicit Acceptance Criteria for Phase 4.7 Implementation

1. ✓ **No DetectionResult changes**: DetectionResult unchanged; immutable contract preserved
2. ✓ **Alert model extended**: New optional fields for assessment, investigation pivots
3. ✓ **DecisionEngine refactored**: Accepts ContextualAssessment as input; uses contextual_confidence for severity
4. ✓ **Beaconing detector unchanged**: Detector logic, thresholds, outputs unchanged
5. ✓ **TemporalEngine unchanged**: Behavioral analysis logic unchanged
6. ✓ **Backward compatible**: Existing code paths still functional; deprecation warnings on old paths
7. ✓ **Replay equivalence maintained**: Live and replay produce semantically identical alerts
8. ✓ **Supporting/contradictory evidence surfaced**: Alert metadata includes assessment evidence breakdown
9. ✓ **Investigation pivots accessible**: Alert metadata includes recommended next investigation steps
10. ✓ **Entity context preserved**: Alert metadata includes process, network, user identity
11. ✓ **Scoring audit trail**: Alert metadata includes detector_confidence + contextual_confidence + reasoning
12. ✓ **UNKNOWN handling correct**: UNKNOWN indicators treated as neutral, not benign/malicious
13. ✓ **Test suite passes**: All existing tests pass; new tests for assessment integration
14. ✓ **Replay tests pass**: Historical log replay produces expected alerts
15. ✓ **Documentation updated**: DETECTION_DESIGN.md and ARCHITECTURE_GUARDRAILS.md reflect new architecture

---

## 18. Architecture Summary

### 18.1 New Pipeline (Recommended)

```
┌─────────────────────────────────────────────────────────┐
│                     Collector / Replay                   │
└────────────────────────┬────────────────────────────────┘
                         │
                    NormalizedEvent
                         │
    ┌────────────────────┼────────────────────┐
    │                    │                    │
    ▼                    ▼                    ▼
TemporalEngine    EndpointCorrelator    FeatureExtractor
    │                    │                    │
    └────────────────────┼────────────────────┘
                         │
              Observe (State Tracking)
                         │
         ┌───────────────┼───────────────┐
         │               │               │
    ▼                ▼                ▼
Beaconing         Correlation    Feature-based
Detector          Detector       Detectors
    │               │               │
    └───────────────┴───────────────┘
            │
         DetectionResult
            │
         NEW STAGE: Enrichment
            │
 ┌──────────────────────────────┐
 │ ContextualIntelligenceService │
 │ - Entity extraction           │
 │ - Prevalence lookup           │
 │ - TI reputation lookup        │
 │ - Evidence fusion             │
 └──────────────────────────────┘
            │
       ContextualAssessment
            │
         NEW STAGE: Decision
            │
 ┌──────────────────────────────┐
 │   DecisionEngine              │
 │ - Severity mapping            │
 │   (uses contextual_confidence)│
 │ - Deduplication               │
 │ - Alert creation              │
 └──────────────────────────────┘
            │
           Alert
         (Enhanced)
            │
      AlertManager
            │
         Output
    (Console, JSON, etc.)
```

### 18.2 Key Architectural Rules

1. **Separation of Concerns**: Detection (pattern match) → Enrichment (context) → Decision (prioritization)
2. **Immutable Records**: DetectionResult, ContextualAssessment, Alert are frozen once created
3. **Audit Trail**: Alert metadata preserves detector confidence + contextual reasoning
4. **No Double-Scoring**: Contextual confidence is additive adjustment, not multiplicative cascade
5. **Explainability**: Alert contains supporting/contradictory evidence breakdown, not just final score
6. **Backward Compatibility**: Alert and DecisionEngine signatures gracefully extended

---

## Conclusion

Phase 4.7 establishes the architecture for converting behavioral detections into contextual, explainable, analyst-useful decisions.

**Key Achievement**: By formalizing the DetectionResult → ContextualAssessment → Alert pipeline and surfacing contextual reasoning to analysts, Threat Hunter transitions from a rule-matching tool into a contextual intelligence engine.

**Risk Level**: Medium. Refactoring is localized to DecisionEngine and Alert model; core detection and temporal logic unchanged. Backward compatibility maintained.

**Next Phase**: Phase 4.7 implementation follows this architecture recommendation. Post-implementation, Phase 4.8 can address Security Onion integration, asset importance modeling, and external TI system hookup.

## Related Documents

- [[Architecture]]
- [[ARCHITECTURE_GUARDRAILS]]
- [[DETECTION_DESIGN]]
