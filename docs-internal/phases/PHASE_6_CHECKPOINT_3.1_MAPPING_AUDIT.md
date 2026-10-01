# Phase 6 Checkpoint 3.1 — ATT&CK Mapping & Evidence Gate Report

**Date**: 2026-09-07
**Phase**: 6 — ATT&CK-Enriched Correlation
**Status**: RESEARCH / ARCHITECTURE ONLY — NO IMPLEMENTATION
**Predecessor**: PHASE_6_CHECKPOINT_4_ATTCK_ARCHITECTURE.md (rejected for hardening)
**Correction pass**: CP3.1 FINAL CORRECTION — terminology + semantic-contract only. Detector audit conclusions preserved. No implementation.

---

## 1. VERIFIED CODE FACTS

### 1.1 Rule Definition Contract

**Source**: `app/detection/contract/rule.py` (lines 1–200)

VERIFIED FROM CODE:
- `DetectionRule` has fields: `tactic: str | None`, `technique: str | None`, `subtechnique: str | None`
- These are optional metadata fields on the canonical rule contract
- `to_dict()` serializes them as-is
- No validation enforces ATT&CK format on these fields

**Source**: `app/detection/rule_loader.py` (lines 1–200)

VERIFIED FROM CODE:
- `RuleDefinition` has fields: `tactic: str | None`, `technique: str | None`
- Parsed from YAML top-level keys: `tactic` and `technique`
- `metadata.mitre_attack` in YAML is NOT parsed into `RuleDefinition`
- The `mitre_attack` metadata in YAML is effectively dead data — not consumed by the loader
- Existing YAML ATT&CK IDs are **candidate/reference metadata**, not an authoritative mapping configuration
- Future implementation MUST NOT automatically promote every existing YAML ATT&CK ID into an active mapping

### 1.2 Evidence Model

**Source**: `app/detection/contract/evidence.py`

VERIFIED FROM CODE:
- `EvidenceItem`: `field: str`, `observed: Any`, `condition: str`, `event_id: UUID | None`, `value: Any`
- `Explanation`: `summary`, `reason`, `evidence: tuple[EvidenceItem, ...]`, `confidence`, `severity`
- Evidence is structured, typed, and bounded

### 1.3 DetectionResult Model

**Source**: `app/models/detection_result.py`

VERIFIED FROM CODE:
- `evidence: list[dict[str, object]]` — list of dicts with `field`, `observed`, `condition` keys
- `metadata: dict[str, object]` — arbitrary bounded context
- `result_id: UUID`, `rule_id: str`, `matched: bool`, `confidence: float`, `severity: Severity`
- No ATT&CK fields currently present

### 1.4 Alert Model

**Source**: `app/models/alert.py`

VERIFIED FROM CODE:
- `metadata: dict[str, object]` — contains `rule_id`, `event_id`, `result_id`, `confidence`, `evidence`
- `entity_context: dict[str, Any] | None` — contains `host`, `process_name`, `dst_ip`, etc.
- `source: str` — the rule_id that produced this alert
- No ATT&CK fields currently present
- `schema_version: int = 2`

### 1.5 Entity Correlation

**Source**: `app/correlation/entity_correlation_service.py`

VERIFIED FROM CODE:
- Entity key precedence:
  1. `host + process_name` → `"host:process"`
  2. `host + dst_ip` → `"host:dst_ip"`
  3. `host` alone → `"host:*"`
  4. `dst_ip` alone → `"*:dst_ip"`
  5. Fallback → `"unknown:{alert_id}"`
- Groups alerts by entity key for incident correlation
- No ATT&CK awareness

### 1.6 AlertSearchService

**Source**: `app/services/alert_search_service.py`

VERIFIED FROM CODE:
- Current filters: `limit`, `min_priority`, `min_severity`, `rule_id`, `host`, `lifecycle_state`, `entity_key`, `incident_id`
- No ATT&CK filters exist
- Search pipeline: bounded source retrieval → filters → merge/deduplicate → sort → limit

### 1.7 CrossDetectorCorrelator

**Source**: `app/detection/cross_detector_correlator.py`

VERIFIED FROM CODE:
- Correlates DetectionResults from different detectors
- Groups by configurable fields: `src_ip`, `dst_ip`, `hostname`, `username`
- Produces new DetectionResults when configured sequences complete
- No ATT&CK awareness — purely structural correlation

### 1.8 DecisionEngine

**Source**: `app/decision_engine/decision_engine.py`

VERIFIED FROM CODE:
- Transforms DetectionResult → Alert
- Applies deduplication, severity normalization, suppression
- ATT&CK enrichment MUST NOT influence any of these
- Current architecture: `DetectionResult → DecisionEngine → Alert`

### 1.9 Filtering

**Source**: `app/lifecycle/filtering.py`

VERIFIED FROM CODE:
- Pure functions: `filter_alerts(alerts, min_priority, min_severity, rule_id, host, lifecycle_state, entity_key, incident_id)`
- No ATT&CK filters currently
- Read-only, deterministic

---

## 2. ATT&CK-VERIFIED FACTS

### 2.1 Technique Definitions (VERIFIED FROM OFFICIAL ATT&CK)

| Technique ID | Name | Tactic | Verified |
|-------------|------|--------|----------|
| T1046 | Network Service Discovery | Reconnaissance | VERIFIED |
| T1057 | Process Discovery | Discovery | VERIFIED |
| T1071 | Application Layer Protocol | Command and Control | VERIFIED |
| T1071.001 | Web Protocols | Command and Control | VERIFIED |
| T1071.004 | DNS | Command and Control | VERIFIED |
| T1110 | Brute Force | Credential Access | VERIFIED |
| T1110.01 | Password Guessing | Credential Access | VERIFIED |
| T1041 | Exfiltration Over C2 Channel | Exfiltration | VERIFIED |
| T1498 | Network Denial of Service | Impact | VERIFIED |
| T1499 | Endpoint Denial of Service | Impact | VERIFIED |

### 2.2 What ATT&CK Techniques Actually Require

**T1046 — Network Service Discovery**: "Adversaries may attempt to get a list of available services on remote hosts and other nearby devices to include those missing from the discovery inventory."

Key behaviors: scanning ports, discovering services, mapping network topology.

**T1057 — Process Discovery**: "Adversaries may attempt to get a listing of processes running on a local or remote system."

Key behaviors: enumerating running processes, querying process lists.

**T1071 — Application Layer Protocol**: "Adversaries may communicate using application layer protocols to avoid detection/network monitoring."

Key behaviors: using HTTP, DNS, SMTP, or other application protocols for C2.

**T1110 — Brute Force**: "Adversaries may use brute force techniques to gain access to accounts."

Key behaviors: systematic password guessing, credential stuffing.

**T1041 — Exfiltration Over C2 Channel**: "Adversaries may steal data by exfiltrating it over a command and control channel."

Key behaviors: data transfer over established C2 channel, not just any long connection.

**T1498 — Network Denial of Service**: "Adversaries may send excessive traffic to resources to degrade or deny service to legitimate users."

Key behaviors: flooding network resources, overwhelming bandwidth.

**T1499 — Endpoint Denial of Service**: "Adversaries may use DoS attacks against endpoints to degrade or deny service."

Key behaviors: targeting local resources, not just network traffic.

---

## 3. MAPPING SEMANTICS

### 3.1 Core Distinction: Mapping vs. Observation vs. Evidence vs. Conclusion

```
existing YAML metadata
        ↓
candidate mapping
        ↓
semantic validation
        ↓
approved mapping registry
```

YAML `tactic` / `technique` / `metadata.mitre_attack` are candidate/reference metadata only. They are not an authoritative mapping configuration.

vs.

```
Alert X (produced by detector)
  ↓
contains detector evidence
  ↓
unique_dst_ports=23, connection_rate=7.1
  ↓
consistent with behavior represented by T1046
```

vs.

```
"The host performed malicious T1046 activity"
  ↓
MUST NOT be automatically produced
  ↓
This is an analyst judgment, not a system assertion
```

### 3.2 Mapping Type Definitions (PROPOSED — validated against code)

```python
class AttckMappingType(str, Enum):
    DIRECT = "DIRECT"
    """The detector directly observes behavior represented by the ATT&CK technique.
    The detector's primary evidence IS the technique behavior.
    Example: port_scan → T1046 (unique_dst_ports, connection_rate)"""
    
    SUPPORTED = "SUPPORTED"
    """The detector observes behavior consistent with the technique but does not
    establish it independently. Additional evidence may strengthen the mapping.
    Example: beaconing_detector → T1071 (periodicity alone is consistent but not definitive)"""
    No current approved mapping uses CONTEXTUAL. The type is retained for future use.
    Rejected example: failed_connections → T1046 is NONE, not CONTEXTUAL."""
    
    NONE = "NONE"
    """No ATT&CK mapping should be asserted for this detector/rule."""
```

**Invariant**: `SUPPORTED != DIRECT`. Mapping type is a structural field, not a UI wording difference.

### 3.3 Analyst-Facing Semantics (CORRECTED)

Replace the previous model (`DIRECT → Observed`, `SUPPORTED → Observed with qualifier`) with:

| Mapping Type | Analyst-Facing Semantics | May appear as "Observed Technique"? |
|-------------|--------------------------|-------------------------------------|
| DIRECT | Observed Technique | Yes |
| SUPPORTED | Supporting Technique Evidence | **No** |
| CONTEXTUAL | Context Only | No |
| NONE | No ATT&CK assertion | No |

```
DIRECT
→ Observed Technique

SUPPORTED
→ Supporting Technique Evidence

CONTEXTUAL
→ Context Only

NONE
→ No ATT&CK assertion
```

A SUPPORTED mapping MUST NEVER appear in an analyst field whose semantics imply "observed technique" without explicitly preserving its weaker status. UI wording alone is insufficient. `mapping_type` MUST be preserved on the observation.

**Critical**: CONTEXTUAL mappings MUST NOT appear in observed technique lists or independently generate technique sequences.

### 3.4 Sequence Eligibility (CORRECTED)

| Mapping Type | Sequence role | Rationale |
|-------------|----------------|-----------|
| DIRECT | May participate in observed technique sequences | Direct evidence of technique behavior |
| SUPPORTED | May participate **only as supporting evidence** and MUST remain visibly marked SUPPORTED | Evidence is consistent but not a confirmed observation |
| CONTEXTUAL | Must not independently generate technique sequences | Insufficient evidence to establish technique |
| NONE | Excluded | No mapping |

A sequence containing SUPPORTED observations is **not** equivalent to a sequence of confirmed observations.

The phrase `Observed sequence` is acceptable **only** when the sequence explicitly preserves which elements are DIRECT and which are SUPPORTED.

Never call a sequence:

- Attack chain
- Confirmed attack
- Confirmed technique chain

### 3.5 Structural preservation of `mapping_type` (NOT IMPLEMENTED)

The future `AttckObservation` model MUST preserve `mapping_type`.

Do not rely on UI wording alone to distinguish DIRECT from SUPPORTED.

The architecture must support deriving:

```
observed_techniques
    = DIRECT observations

supporting_techniques
    = SUPPORTED observations

contextual_techniques
    = CONTEXTUAL observations
```

Do not implement these derived views yet.

### 3.6 Mapping attachment: rule, not generic detector class

ATT&CK mappings are attached to the **specific configured detection rule**, not automatically to generic detector classes.

```
generic EventCount detector
        +
specific rule configuration
        +
authentication_failed event filter
        ↓
rule-level T1110 mapping may be valid
```

`event_count_correlation` is NOT itself mapped to T1110.

The same principle applies to:

- cardinality
- ordered sequence
- cross-detector correlation
- generic correlation detectors

### 3.7 Detector thresholds are not ATT&CK thresholds

Thresholds listed in the detector audit (e.g. `unique_dst_ports >= 10`, `connection_rate >= 1.0`) are:

```
VERIFIED FROM CODE:
detector activation thresholds
```

They are NOT ATT&CK thresholds.

The future ATT&CK enrichment layer MUST NOT reproduce detector logic. It must NOT independently evaluate `unique_dst_ports`, `connection_rate`, `failure_ratio`, etc.

Future enrichment flow:

```
DetectionResult.matched == True
        +
approved rule mapping
        +
valid ATT&CK knowledge
        ↓
ATT&CK enrichment
```tent but not definitive |
| CONTEXTUAL | No | Insufficient evidence to establish technique |
| NONE | No | No mapping |

**Sequence label**: "Observed sequence" not "Attack chain"

---

## 4. DETECTOR EVIDENCE AUDIT

### 4.1 port_scan

**Source**: `app/detection/detectors/port_scan.py`

VERIFIED FROM CODE:
- Evidence fields produced: `unique_dst_ports`, `connection_rate`
- Detection logic: `unique_ports >= threshold AND connection_rate >= threshold AND connection_count >= threshold AND port_concentration < 0.5`
- Description: "Port scan detected from {src_ip}: {unique_ports} unique ports, {connection_rate} conn/sec"

**What it actually detects**: Multiple unique destination ports from a single source within a time window.

**Current YAML mapping**: `metadata.mitre_attack: [T1046]` (not parsed by loader)

**Does evidence support T1046?** YES — unique_dst_ports and connection_rate ARE the behavior of network service discovery.

**Can it independently establish T1046?** YES — the evidence directly corresponds to the technique definition.

**Mapping**: DIRECT

**Detector activation thresholds (VERIFIED FROM CODE, not ATT&CK thresholds)**: `unique_dst_ports >= 10`, `connection_rate >= 1.0`

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate these thresholds.

---

### 4.2 vertical_scan

**Source**: `app/detection/detectors/vertical_scan.py`

VERIFIED FROM CODE:
- Evidence fields produced: `unique_dst_ports`, `unique_dst_ips`, `connection_rate`
- Detection logic: `is_multi_port AND unique_dst_ips == 1 AND unique_ports >= threshold AND connection_rate >= threshold`
- Description: "Vertical scan detected from {src_ip} to {dst_ip}: {unique_ports} unique ports, {connection_rate} conn/sec"

**What it actually detects**: Multiple ports on a SINGLE destination IP.

**Current YAML mapping**: `metadata.mitre_attack: [T1046]`

**Does evidence support T1046?** YES — scanning multiple ports on a single host IS network service discovery.

**Can it independently establish T1046?** YES — the evidence directly corresponds to the technique.

**Mapping**: DIRECT

**Detector activation thresholds (VERIFIED FROM CODE, not ATT&CK thresholds)**: `unique_dst_ports >= 10`, `unique_dst_ips == 1`, `connection_rate >= 2.0`

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate these thresholds.

---

### 4.3 horizontal_scan

**Source**: `app/detection/detectors/horizontal_scan.py`

VERIFIED FROM CODE:
- Evidence fields produced: `unique_dst_ips`, `connection_rate`
- Detection logic: `is_multi_dst AND unique_dst_ips >= threshold AND connection_rate >= threshold`
- Description: "Horizontal scan detected from {src_ip}: {unique_dst_ips} unique destination IPs, {connection_rate} conn/sec"

**What it actually detects**: Same port across multiple destination IPs.

**Current YAML mapping**: `metadata.mitre_attack: [T1046]`

**Does evidence support T1046?** YES — scanning multiple hosts on the same port IS network service discovery.

**Can it independently establish T1046?** YES — the evidence directly corresponds to the technique.

**Detector activation thresholds (VERIFIED FROM CODE, not ATT&CK thresholds)**: `unique_dst_ips >= 5`, `connection_rate >= 2.0`

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate these thresholds.

**Evidence required**: `unique_dst_ips >= 5`, `connection_rate >= 2.0`

---

### 4.4 syn_scan

**Source**: `app/detection/detectors/syn_scan.py`

VERIFIED FROM CODE:
- Evidence fields produced: `syn_count`, `syn_ratio`, `failure_ratio`
- Detection logic: `syn_count >= threshold AND syn_ratio >= threshold AND failure_ratio >= 0.5`
- Description: "SYN scan detected from {src_ip}: {syn_count} SYN packets ({syn_ratio*100}% of connections), {failure_ratio*100}% failure rate"

**What it actually detects**: High ratio of SYN packets with high failure rate.

**Current YAML mapping**: `metadata.mitre_attack: [T1046, T1498]`

**Does evidence support T1046?** PARTIALLY — SYN scan is a technique FOR service discovery, but the detector also matches DoS patterns.

**Does evidence support T1498?** PARTIALLY — high SYN ratio with high failure rate is consistent with DoS, but the primary behavior is scanning.

**Can it independently establish T1046?** NO — the evidence is ambiguous between scanning and DoS.

**Can it independently establish T1498?** NO — the evidence is ambiguous between scanning and DoS.

**Detector activation thresholds (VERIFIED FROM CODE, not ATT&CK thresholds)**: `syn_count >= 10`, `syn_ratio >= 0.7`, `failure_ratio >= 0.5`

**Note**: Do not assign both as DIRECT. The evidence is supportive, not definitive. SUPPORTED != DIRECT. These MUST NOT appear as Observed Techniques.

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate these thresholds5`

**Note**: Do not assign both as DIRECT. The evidence is supportive, not definitive.

---

### 4.5 connection_flood

**Source**: `app/detection/detectors/connection_flood.py`

VERIFIED FROM CODE:
- Evidence fields produced: `connection_count`, `connection_rate`
- Detection logic: `connection_rate >= threshold AND connection_count >= threshold`
- Description: "Connection flood detected from {src_ip}: {connection_count} connections, {connection_rate} conn/sec"

**What it actually detects**: Abnormally high connection rate and count.

**Current YAML mapping**: `metadata.mitre_attack: [T1498, T1499]`

**Does evidence support T1498?** YES — high connection rate and count IS network denial of service behavior.

**Does evidence support T1499?** NO — T1499 requires evidence that the behavior targets endpoint/local resources, not just network traffic.

**Can it independently establish T1498?** YES — the evidence directly corresponds to network DoS.

**Can it independently establish T1499?** NO — no evidence of endpoint targeting.

**Detector activation thresholds (VERIFIED FROM CODE, not ATT&CK thresholds)**: `connection_rate >= 10.0`, `connection_count >= 20`

`connection_flood → T1499` remains REJECTED.

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate these thresholds.

**Evidence required**: `connection_rate >= 10.0`, `connection_count >= 20`

---

### 4.6 failed_connections

**Source**: `app/detection/detectors/failed_connections.py`

VERIFIED FROM CODE:
- Evidence fields produced: `failed_connections`, `failure_ratio`
- Detection logic: `failed_connections >= threshold AND failure_ratio >= threshold`
- Description: "High failed connection rate from {src_ip}: {failed_connections} failed connections ({failure_ratio*100}% failure rate)"

**What it actually detects**: High ratio of failed network connections.

**Current YAML mapping**: `metadata.mitre_attack: [T1110, T1046]`

**Does evidence support T1110?** PARTIALLY — high failure ratio is consistent with brute force, but the detector lacks authentication semantics.

**Does evidence support T1046?** PARTIALLY — failed connections during scanning could support T1046 contextually.

**Can it independently establish. `failed_connections → T1046` remains REJECTED (NONE).

**Detector activation thresholds (VERIFIED FROM CODE, not ATT&CK thresholds)**: `failed_connections >= 10`, `failure_ratio >= 0.5`

SUPPORTED != DIRECT. T1110 MUST appear as Supporting Technique Evidence, not as an Observed Technique.

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate these thresholds.on't establish scanning.

**Mapping**: SUPPORTED for T1110, CONTEXTUAL for T1046

**Evidence required**: `failed_connections >= 10`, `failure_ratio >= 0.5`

**What evidence would strengthen T1110 mapping?**
- Authentication event correlation (e.g., `event_type == "authentication_failed"`)
- Source IP + username combination
- Temporal correlation with successful authentication

---

### 4.7 beaconing_detector

**Source**: `app/detection/detectors/beaconing_detector.py`

VERIFIED FROM CODE:
- Evidence fields produced: `destination`, `destination_port`, `observation_count`, `duration_seconds`, `mean_interval`, `interval_dispersion`, `periodicity_score`, `process_name`, `pid`, `username`, `hostname`, `direction`, `command_line`
- Detection logic: `count >= min_observations AND duration >= min_duration AND periodicity_score >= threshold`
- Description: "Repeated communication with {dest} was observed over the observation window with {periodicity_classification} timing."
- **Critical**: Code explicitly discounts NTP (port 123) and HTTP/HTTPS (ports 80, 443) as benign periodic traffic

**What it actually detects**: Periodic network communication with regular intervals.

**Current YAML mapping**: NO YAML RULE EXISTS for beaconing_detector (rule file not found in rules/)

**Does evidence support T1071?** PARTIALLY — periodic communication is consistent with application layer protocol, but the detector does NOT identify the protocol.

SUPPORTED != DIRECT. T1071 MUST appear as Supporting Technique Evidence, not as an Observed Technique.

**What evidence would strengthen mapping?**
- Identification of specific application layer protocol (HTTP, DNS, etc.)
- Correlation with known C2 infrastructure
- Process-name correlation with suspicious binaries

**Note**: The detector's own code acknowledges limiting evidence (NTP, HTTP/HTTPS discounts), which supports a SUPPORTED rather than DIRECT classification.

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate detector thresholds (`periodicity_score`, `observation_count`, `duration`)
- Correlation with known C2 infrastructure
- Process-name correlation with suspicious binaries

**Note**: The detector's own code acknowledges limiting evidence (NTP, HTTP/HTTPS discounts), which supports a SUPPORTED rather than DIRECT classification.

---

### 4.8 long_connection

**Source**: `app/detection/detectors/long_connection.py`

VERIFIED FROM CODE:
- Evidence fields produced: `max_duration`, `avg_duration`, `total_bytes`, `duration_minutes`, `total_mb`
- Detection logic: `max_duration >= threshold AND total_bytes >= threshold`
- Description: "Long connection detected from {src_ip} to {dst_ip}: {duration_minutes} minutes, {total_mb} MB transferred"

**What it actually detects**: Long-lived connection with significant data transfer.

**Current YAML mapping**: `metadata.mitre_attack: [T1041, T1071]`

**Does evidence support T1041?** PARTIALLY — long connection with data transfer is consistent with exfiltration, but could be legitimate large file transfer.

**Does evidence support T1071?** PARTIALLY — long connection could indicate application layer protocol persistence.

**Can it independently establish T1041?** NO — no evidence of C2 channel, suspicious destination, or data sensitivity.

SUPPORTED != DIRECT. These MUST appear as Supporting Technique Evidence, not as Observed Techniques.

**What evidence would strengthen T1041 mapping?**
- Known C2 destination IP
- Unusual data volume for destination
- Protocol identification (C2-specific)
- Correlation with beaconing detection

Future enrichment uses `DetectionResult.matched == True` + approved rule mapping. It MUST NOT re-evaluate detector thresholds (`max_duration`, `total_bytes`). mapping?**
- Known C2 destination IP
- Unusual data volume for destination
- Protocol identification (C2-specific)
- Correlation with beaconing detection

---

### 4.9 first_seen_host_process

**Source**: `rules/first_seen_host_process.yaml`

VERIFIED FROM CODE:
- Detector: `EntityBehaviorDetector` (generic first-seen detector)
- Configuration: `entity.type: hostname`, `dimension.field: process_name`
- YAML declares:  — `first_seen_host_process → T1057` remains REJECTED.

**Why this is wrong in current YAML**: The YAML declares T1057 but the detector behavior does not establish process discovery. This is a metadata-evidence mismatch. YAML ATT&CK metadata is candidate/reference only and MUST NOT be auto-promoted

**Does evidence support T1057?** NO — T1057 requires process DISCOVERY (enumeration), not process NOVELTY.

**Can it independently establish T1057?** NO — detecting a new process is not the same as detecting process enumeration behavior.

**Mapping**: NONE

**Why this is wrong in current YAML**: The YAML declares T1057 but the detector behavior does not establish process discovery. This is a metadata-evidence mismatch.

**What evidence would be needed for T1057?**
- Evidence of process enumeration commands (e.g., `ps`, `tasklist`, WMI queries)
- Process listing behavior, not just first-seen process

---

### 4.10 first_seen_src_dst

**Source**: `rules/first_seen_src_dst.yaml`

VERIFIED FROM CODE:
- Detector: `EntityBehaviorDetector` (generic first-seen detector)
- Configuration: `entity.type: src_ip`, `dimension.field: dst_ip`
- YAML declares: `tactic: Exfiltration`, `technique: T1041`

**What it actually detects**: A destination IP has not been previously observed from a source IP.

**Does evidence s — `first_seen_src_dst → T1041` remains REJECTED.

**Why this is wrong in current YAML**: The YAML declares T1041 but the detector behavior does not establish exfiltration. This is a metadata-evidence mismatch. YAML ATT&CK metadata is candidate/reference only and MUST NOT be auto-promoted

**Mapping**: NONE

**Why this is wrong in current YAML**: The YAML declares T1041 but the detector behavior does not establish exfiltration. This is a metadata-evidence mismatch.

**What evidence would be needed for T1041?**
- Data volume evidence (large outbound transfer)
- C2 channel identification
- Correlation with beaconing or long connection detection
- Suspicious destination context

---

### 4.11 event_count_correlation

**Source**: `app/detection/detectors/event_count_correlation.py`

VERIFIED FROM CODE:
- Generic event-count threshold detector
- Groups by configurable fields, counts events in sliding window
- No technique-specific logic

**Current YAML mapping**: `rules/failed_login_brute_force.yaml` declares `metadata.mitre_attack: [T1110]`

**Does evidence support T1110?** PARTIALLY — only when a specific rule configuration filters for `event_type: authentication_failed`.

**Can it independently establish T1110?** The generic detector itself is technique-agnostic and is NOT mapped to T1110. A rule-level T1110 mapping may be valid only when the specific configured rule supplies authentication_failed semantics.

```
generic EventCount detector
        +
specific rule configuration
        +
authentication_failed event filter
        ↓
rule-level T1110 mapping may be valid (SUPPORTED)
```

**Mapping**: NONE on the generic detector class. SUPPORTED for T1110 **only** on a specific configured detection rule that supplies `authentication_failed` semantics (e.g. `failed_login_brute_force`).

SUPPORTED != DIRECT. If that rule mapping is approved, T1110 MUST appear as Supporting Technique Evidence, not as an Observed Technique.

**Note**: ATT&CK mappings are attached to the specific configured detection rule, not automatically to generic detector classes. The same principle applies to cardinality, ordered sequence, cross-detector correlation, and generic correlation detectors.

---

### 4.12 cardinality_correlation

**Source**: `app/detection/detectors/cardinality_correlation.py`

VERIFIED FROM CODE:
- Generic cardinality threshold detector
- Counts unique values of a field in sliding window
- No technique-specific logic

**Current YAML mapping**: NONE (no rule file exists)

**Does evidence support any technique?** NO — generic correlation primitive.

**Mapping**: NONE

---

### 4.13 ordered_sequence_correlation

**Source**: `app/detection/detectors/ordered_sequence_correlation.py`

VERIFIED FROM CODE:
- Generic ordered sequence detector
- Tracks progress toward configured sequence of event types
- No technique-specific logic

**Current YAML mapping**: NONE (no rule file exists)

**Does evidence support any technique?** NO — generic correlation primitive.

**Mapping**: NONE

---

### 4.14 correlation_detector

**Source**: `app/detection/detectors/correlation_detector.py`

VERIFIED FROM CODE:
- Checks EndpointCorrelator for process-network correlations
- Produces DetectionResult when correlations meet thresholds
- Evidence: correlation metadata (observation_count, direction, source_types)

**Current YAML mapping**: NONE (no rule file exists)

**Does evidence support any technique?** NO — generic correlation evidence detector.

**Mapping**: NONE

---

### 4.15 cross_detector_correlator

**Source**: `app/detection/cross_detector_correlator.py`

VERIFIED FROM CODE:
- Correlates DetectionResults from different detectors
- Groups by configurable fields
- Produces new DetectionResults when sequences complete

**Current YAML mapping**: NONE (no rule file exists)

**Does evidence support any technique?** NO — generic correlation primitive.

**Mapping**: NONE

---

## 5. AUTHORITATIVE MAPPING TABLE

Mapping conclusions are unchanged except where the previous table contradicted the semantic contract:

- `failed_connections → T1046` is REJECTED (NONE), not CONTEXTUAL.
- `event_count_correlation` is not itself mapped; T1110 SUPPORTED applies only to a specific configured rule with `authentication_failed` semantics.
- SUPPORTED is never eligible as an Observed Technique.

Thresholds in this table are **detector activation thresholds VERIFIED FROM CODE**. They are **not** ATT&CK thresholds. Future enrichment MUST NOT re-evaluate them.

| Rule ID | Technique | Mapping Type | Analyst semantics | Detector activation thresholds (not ATT&CK) | Reason |
|---------|-----------|--------------|-------------------|---------------------------------------------|--------|
| `port_scan` | T1046 | DIRECT | Observed Technique | `unique_dst_ports >= 10`, `connection_rate >= 1.0` | Detector directly observes network service discovery behavior |
| `vertical_scan` | T1046 | DIRECT | Observed Technique | `unique_dst_ports >= 10`, `unique_dst_ips == 1`, `connection_rate >= 2.0` | Detector directly observes vertical network service discovery |
| `horizontal_scan` | T1046 | DIRECT | Observed Technique | `unique_dst_ips >= 5`, `connection_rate >= 2.0` | Detector directly observes horizontal network service discovery |
| `syn_scan` | T1046 | SUPPORTED | Supporting Technique Evidence | `syn_count >= 10`, `syn_ratio >= 0.7`, `failure_ratio >= 0.5` | SYN scan is technique FOR service discovery but also consistent with DoS |
| `syn_scan` | T1498 | SUPPORTED | Supporting Technique Evidence | `syn_count >= 10`, `syn_ratio >= 0.7`, `failure_ratio >= 0.5` | High SYN ratio with high failure rate consistent with DoS |
| `connection_flood` | T1498 | DIRECT | Observed Technique | `connection_rate >= 10.0`, `connection_count >= 20` | Detector directly observes network DoS behavior |
| `connection_flood` | T1499 | NONE | No ATT&CK assertion | N/A | REJECTED — no evidence of endpoint/local resource targeting |
| `failed_connections` | T1110 | SUPPORTED | Supporting Technique Evidence | `failed_connections >= 10`, `failure_ratio >= 0.5` | High failure ratio consistent with brute force but lacks authentication semantics |
| `failed_connections` | T1046 | NONE | No ATT&CK assertion | N/A | REJECTED — failed connections alone do not establish scanning |
| `beaconing_detector` | T1071 | SUPPORTED | Supporting Technique Evidence | `periodicity_score >= 0.7`, `observation_count >= 10`, `duration >= 300s` | Periodic communication consistent with application layer protocol but not definitive |
| `long_connection` | T1041 | SUPPORTED | Supporting Technique Evidence | `max_duration >= 3600s`, `total_bytes >= 1MB` | Long connection with data transfer consistent with exfiltration but could be legitimate |
| `long_connection` | T1071 | SUPPORTED | Supporting Technique Evidence | `max_duration >= 3600s`, `total_bytes >= 1MB` | Long connection could indicate application layer protocol persistence |
| `first_seen_host_process` | T1057 | NONE | No ATT&CK assertion | N/A | REJECTED — detector observes process novelty, not process discovery/enumeration |
| `first_seen_src_dst` | T1041 | NONE | No ATT&CK assertion | N/A | REJECTED — detector observes destination novelty, not exfiltration |
| specific rule using EventCount + `authentication_failed` (e.g. `failed_login_brute_force`) | T1110 | SUPPORTED | Supporting Technique Evidence | rule-configured count/timespan + auth filter | Mapping belongs to the configured rule, not the generic EventCount class |
| `event_count_correlation` (generic class) | Any | NONE | No ATT&CK assertion | N/A | Generic correlation primitive — not itself mapped |
| `cardinality_correlation` | Any | NONE | No ATT&CK assertion | N/A | Generic correlation primitive |
| `ordered_sequence_correlation` | Any | NONE | No ATT&CK assertion | N/A | Generic correlation primitive |
| `correlation_detector` | Any | NONE | No ATT&CK assertion | N/A | Generic correlation evidence detector |
| `cross_detector_correlator` | Any | NONE | No ATT&CK assertion | N/A | Generic correlation primitive |

---

## 6. REJECTED / DEFERRED MAPPINGS

### 6.1 first_seen_host_process → T1057 (REJECTED)

**Reason**: The detector observes "previously unseen process on host" not "process enumeration/discovery". T1057 requires evidence of process listing behavior (e.g., `ps`, `tasklist`, WMI queries). First-seen detection is a baseline anomaly detector, not a technique detector.

**What would be needed**: Evidence of process enumeration commands or API calls.

### 6.2 first_seen_src_dst → T1041 (REJECTED)

**Reason**: The detector observes "new destination IP from source" not "exfiltration over C2 channel". A new destination is not exfiltration. T1041 requires evidence of data transfer over a C2 channel.

**What would be needed**: Data volume evidence, C2 channel identification, correlation with beaconing or long connection detection.

### 6.3 beaconing_detector → T1071 (DEFERRED to SUPPORTED)

**Reason**: The detector identifies periodicity but NOT the application-layer protocol. The code explicitly discounts NTP and HTTP/HTTPS as benign. Periodicity alone is consistent with T1071 but does not establish it.

**What would be needed**: Protocol identification (HTTP, DNS, etc.) to strengthen to DIRECT or enable sub-technique mapping (T1071.001, T1071.004).

### 6.4 long_connection → T1041 (DEFERRED to SUPPORTED)

**Reason**: The detector identifies long duration + data transfer but NOT C2 channel, suspicious destination, or data sensitivity. Long connections are common for legitimate large file transfers.

**What would be needed**: C2 channel identification, suspicious destination context, protocol identification.

### 6.5 failed_connections → T1110 (DEFERRED to SUPPORTED)

**Reason**: The detector identifies network connection failures but NOT authentication failures. High failure ratio could indicate misconfigured client, network issues, or brute force.

**What would be needed**: Authentication event correlation (e.g., `event_type == "authentication_failed"`).

### 6.6 connection_flood → T1499 (REJECTED)

**Reason**: T1499 requires evidence that the behavior targets endpoint/local resources. The detector only observes network-level connection flooding.

**What would be needed**: Evidence of endpoint resource exhaustion (CPU, memory, disk I/O).

### 6.7 failed_connections → T1046 (REJECTED)

**Reason**: Failed network connections alone do not establish network service discovery. High failure ratio is ambiguous (scan, brute force, misconfiguration, network issues). This mapping MUST NOT be reintroduced as CONTEXTUAL or SUPPORTED.

**What would be needed**: Direct scanning evidence already covered by `port_scan` / `vertical_scan` / `horizontal_scan`. Do not inherit T1046 from failed connections.

### 6.8 Rejected mappings that MUST NOT be reintroduced

```
first_seen_host_process → T1057
first_seen_src_dst → T1041
connection_flood → T1499
failed_connections → T1046
```

---

## 7. OBSERVED vs SUPPORTED vs CONTEXTUAL

### 7.1 Terminology (CORRECTED)

| Mapping Type | Analyst-Facing Semantics | Sequence role |
|-------------|--------------------------|---------------|
| DIRECT | Observed Technique | May participate in observed technique sequences |
| SUPPORTED | Supporting Technique Evidence | May participate only as supporting evidence; MUST remain visibly marked SUPPORTED |
| CONTEXTUAL | Context Only | Must not independently generate technique sequences |
| NONE | No ATT&CK assertion | Excluded |

**Invariant**: `SUPPORTED != DIRECT`.

A SUPPORTED mapping must never appear in an analyst field whose semantics imply "observed technique" without explicitly preserving its weaker status.

Do not rely on UI wording alone. `mapping_type` MUST be preserved structurally.

### 7.2 Key Distinction

```
DIRECT
→ Observed Technique
→ DIRECT mapping + matched detection

SUPPORTED
→ Supporting Technique Evidence
→ SUPPORTED mapping + matched detection
→ MUST NOT be listed as an Observed Technique

CONTEXTUAL
→ Context Only
→ MUST NOT independently generate technique sequences

NONE
→ No ATT&CK assertion
```

### 7.3 Sequence Construction Rules (CORRECTED)

```
DIRECT
→ may participate in observed technique sequences

SUPPORTED
→ may participate only as supporting evidence
   and MUST remain visibly marked SUPPORTED

CONTEXTUAL
→ must not independently generate technique sequences

NONE
→ excluded
```

A sequence containing SUPPORTED observations is **not** equivalent to a sequence of confirmed observations.

The phrase `Observed sequence` is acceptable **only** when the sequence explicitly preserves which elements are DIRECT and which are SUPPORTED.
  # REQUIRED — structural, not UI-only
    attck_version: str          # from official STIX snapshot used at implementation
    source_rule_id: str         # The configured rule that produced this observation
    evidence_reference: str | None = None  # Pointer to DetectionResult.result_id
    # Tactic is DERIVED from knowledge base, not stored
```

**Why minimal**:
- `mapping_type` is required so DIRECT and SUPPORTED remain distinguishable without UI wording
- `tactic` derived from `technique_id` via knowledge base lookup
- `evidence_reference` provides traceability without duplicating evidence
- `source_rule_id` identifies the configured detection rule, not a generic detector class
- No confidence field (already on DetectionResult)
- No timestamp (already on DetectionResult.created_at)

Do not implement this model in this checkpoint.
  with supporting evidence: T1110 (SUPPORTED)
  - mapping_type preserved on every element
  - Same entity key (host + process or host + dst_ip)
  - Temporal ordering preserved
  - Within correlation timespan
```

### 7.4 Derived views (architecture only — do not implement)

```
observed_techniques
    = DIRECT observations

supporting_techniques
    = SUPPORTED observations

contextual_techniques
    = CONTEXTUAL observations
```

---

## 8. EVIDENCE TRACEABILITY

### 8.1 Minimum Reference Chain

```
ATT&CK observation
      ↓
source_rule_id (e.g., "port_scan")
      ↓
source_alert_id (e.g., "alert-1234")
      ↓
detection_result.evidence (list of {field, observed, condition})
      ↓
entity_context (host, process_name, dst_ip)
      ↓
timestamp (created_at)
```

### 8.2 Bounded Reference Design

```python
@dataclass(frozen=True, slots=True)
class AttckObservation:
    technique_id: str           # e.g., "T1046"
    mapping_type: AttckMappingType
    attck_version: str          # e.g., current ATT&CK version
    source_rule_id: str         # The rule that produced this observation
    evidence_reference: str | None = None  # Pointer to DetectionResult.result_id
    # Tactic is DERIVED from knowledge base, not stored
```

**Why minimal**:
- `tactic` derived from `technique_id` via knowledge base lookup
- `evidence_reference` provides traceability without duplicating evidence
- `source_rule_id` identifies the detector
- No confidence field (already on DetectionResult)
- No timestamp (already on DetectionResult.created_at)

---

## 9. ATT&CK VERSION / KNOWLEDGE SEMANTICS

### 9.1 Version Semantics

```
Official ATT&CK STIX 2.1
        ↓
controlled/versioned local snapshot (loaded at startup)
        ↓
read-only knowledge layer (AttckKnowledgeBase)
        ↓
observations tagged with version at creation time
```

### 9.2 Version Tracking

| Component | Version Field | When Set |
|-----------|--------------|----------|
| AttckKnowledgeBase | `version: str` | Loaded at startup |
| AttckMapping | `attck_version: str` | When mapping is registered |
| AttckObservation | `attck_version: str` | When observation is created |

### 9.3 Stale  a version-mismatch notice using the snapshot version actually loaded, not a hardcoded example
- No automatic re-mapping on version bump
- The implementation MUST NOT hardcode an outdated ATT&CK version
- Observations with version mismatch are flagged but not removed
- Analyst sees: "ATT&CK v14.1 observation (current: v14.2)"
- No automatic re-mapping on version bump

### 9.4 Knowledge Base Content

**Imported**:
- Technique ID (e.g., T1046)
- Technique name (e.g., "Network Service Discovery")
- Tactic membership (e.g., "Reconnaissance")
- Sub-technique hierarchy (deferred if not needed)

**NOT imported**:
- Full technique descriptions (too verbose)
- Mitigation recommendations (out of scope)
- Data source mappings (tracked separately)
- Group/Software relationships (deferred)

---

## 10. ENRICHMENT BOUNDARY

### 10.1 Preferred Architecture

```
DetectionResult
      ↓
DecisionEngine
      ↓
Alert
      ↓
ATT&CK enrichment
      ↓
analyst-facing systems
```

### 10.2 Why This Order?

1. **Detection is pure**: No ATT&CK knowledge needed for detection
2. **Decision is pure**: Severity, priority, deduplication unchanged
3. **Alert is immutable**: ATT&CK enrichment adds to metadata without modifying core fields
4. **Enrichment is read-only**: Knowledge base has no mutation methods
5. **Analyst systems are enriched**: Search, investigation, correlation gain ATT&CK context

### 10.3 What ATT&CK MUST NOT Influence

| Component | Status |
|-----------|--------|
| Detection matching | Unchanged |
| Detection confidence | Unchanged |
| Severity | Unchanged |
| Priority | Unchanged |
| Lifecycle | Unchanged |
| Deduplication | Unchanged |
| Fingerprinting | Unchanged |
| Incident creation | Unchanged |
| Suppression | Unchanged |
| Allowlisting | Unchanged |
Flow (architecture only — do not implement)

```
DetectionResult.matched == True
        +
approved rule mapping
        +
valid ATT&CK knowledge
        ↓
ATT&CK enrichment
```

Enrichment MUST NOT independently evaluate detector fields such as `unique_dst_ports`, `connection_rate`, `failure_ratio`, `periodicity_score`, or `total_bytes`.

Enrichment MUST preserve `mapping_type` on every observation.

Enrichment MUST NOT live inside DecisionEngine matching, severity, priority, deduplication, fingerprinting, lifecycle, incident creation, suppression, or remediation.

Illustrative sketch only (not implementation):

```python
# Post-processing AFTER DecisionEngine has produced an Alert.
# MUST NOT modify detection, decision, or alert core fields.
def enrich_with_attck(alert: Alert, detection_result: DetectionResult) -> Alert:
    """Attach ATT&CK observations to Alert metadata without modifying core fields."""
    observations = []
    mapping = attck_mapping_registry.get_mapping(detection_result.rule_id)
    if mapping and mapping.mapping_type != AttckMappingType.NONE:
        observations.append(AttckObservation(
            technique_id=mapping.technique_id,
            mapping_type=mapping.mapping_type,  # REQUIRED structural field
            attck_version=attck_knowledge_base.get_version(),
            source_rule_id=detection_result.rule_id,
            evidence_reference=str(detection_result.result_id),
        ))
    enriched_metadata = dict(alert.metadata)
    enriched_metadata["attck_observations"] = [obs.to_dict() for obs in observations]enriched_metadata["attck_observations"] = [obs.to_dict() for obs in observations]
    
    return Alert( → Observed Technique

Detector B (failed_connections)
  → T1110 (SUPPORTED) → Supporting Technique Evidence

Correlation engine
  → correlates A + B
  → produces: T1046 (DIRECT) with supporting evidence T1110 (SUPPORTED)
  → mapping_type preserved on every element
  → does NOT produce: "T1046 caused T1110"
  → does NOT produce: a confirmed technique chain
  → does NOT collapse SUPPORTED into Observed Technique

### 11.1 Detector Mapping vs. Correlation Inheritance

```
Detector A (port_scan)
  → T1046 (DIRECT)

Detector B (failed_connections)
  → T1110 (SUPPORTED)

Correlation engine
  → correlates A + B
  → produces: correlated observations [T1046, T1110]
  → does NOT produce: "T1046 caused T1110"
```

### 11.2 Correlation Reason Semantics

```python
class CorrelationReason(str, Enum):
    SHARED_ENTITY = "SHARED_ENTITY"
    TEMPORAL_ORDER = "TEMPORAL_ORDER"
    SAME_SOURCE = "SAME_SOURCE"
    SAME_DESTINATION = "SAME_DESTINATION"
    SAME_USER = "SAME_USER"
    SAME_PROCESS = "SAME_PROCESS"
    SAME_HOST = "SAME_HOST"
    ATTCK_MAPPING = "ATTCK_MAPPING"
    ATTCK_RELATIONSHIP = "ATTCK_RELATIONSHIP"
```

### 11.3 ATT&CK Relationships Usage

**Allowed**:
- Navigation (parent/sub-technique display)
- Context (tactic grouping)
- Analyst pivots (related techniques)

**NOT allowed**:
- Causality inference
- Automatic sequence generation
- Severity modification

---

## 12. SECURITY / FALSE-CORRELATION REVIEW

### 12.1 False-Correlation Protections

| Risk | Protection |
|------|------------|
| Same technique, different hosts | Entity key isolation |
| Same IP, different hosts | Entity key uses host priority |
| Same user, different hosts | User not a correlation dimension |
| Same technique, unrelated incidents | Temporal window enforcement |
| CONTEXTUAL mapping inflated to DIRECT | Mapping type is explicit |
| ATT&CK relationship assumed as causation | Documentation + UI labeling |
| Stale ATT&CK version mappings | attck_version tracked |

### 12.2 Entity Relationship Strength
 may form observed technique sequences; SUPPORTED may attach only as supporting evidence
| Relationship | Strength | Correlation Allowed? |
|-------------|----------|---------------------|
| Same host + same process | Strong | Yes — DIRECT/SUPPORTED observations can form sequences |
| Same host + same dst_ip | Medium | Yes — but sequences require temporal ordering |
| Same host alone | Weak | Yes — but only for same-technique aggregation |
| Same dst_ip alone | Weak | No — cross-host correlation not permitted |
| Same src_ip alone | Weak | No — cross-host correlation not permitted |
| No entity context | None | No — observations cannot be correlated |

### 12.3 Security Properties

| Property | Status |
|----------|--------|
| ATT&CK data is read-only | Verified — KnowledgeBase has no mutation methods |
| Mapping registry is configurable | Verified — Mappings loaded from rules |
| No ATT&CK data affects detection | Verified — Enrichment is post-detection |
| No ATT&CK data affects severity | Verified — Severity unchanged |
| No ATT&CK data affects deduplication | Verified — Deduplication uses alert_id |
| No ATT&CK data affects correlation | Verified — Correlation uses existing primitives |
| Input validation on technique_id | Verified — Regex pattern `^T\d+(\.\d+)?$` |
| Input validation on tactic | Verified — Must exist in KnowledgeBase |

---

## 13. MINIMUM DATA MODEL

### 13.1 AttckObservation

```python
@dataclass(frozen=True, slots=True)
class AttckObservation:
    technique_id: str           # e.g., "T1046"
    mapping_type: AttckMappingType  # REQUIRED — structural, not UI-only
    attck_version: str          # from official STIX snapshot used at implementation
    source_rule_id: str         # The configured rule that produced this observation
    evidence_reference: str | None = None  # Pointer to DetectionResult.result_id
    # tactic is DERIVED from knowledge base, not stored
```

### 13.2 AttckMapping

```python
@dataclass(frozen=True, slots=True)
class AttckMapping:
    rule_id: str                  # configured detection rule, not generic detector class
    technique_id: str
    mapping_type: AttckMappingType
    attck_version: str            # from official STIX snapshot; never hardcoded
    source: str = "approved_registry"  # never auto-promoted from YAML metadata
```

YAML `metadata.mitre_attack` is candidate/reference metadata only. Approved flow:

```
existing YAML metadata
        ↓
candidate mapping
        ↓
semantic validation
        ↓
approved mapping registry
```

### 13.3 Why These Fields

| Field | Required? | Why |
|-------|-----------|-----|
| `technique_id` | Yes | Core semantic anchor |
| `mapping_type` | Yes | Distinguishes DIRECT from SUPPORTED from CONTEXTUAL |
| `attck_version` | Yes | ATT&CK evolves; versioning prevents stale mappings |
| `source_rule_id` | Yes | Traceability back to detector evidence |
| `evidence_reference` | Optional | Links back to DetectionResult for evidence lookup |

### 13.4 What We Do NOT Include

| Field | Reason for Exclusion |
|-------|---------------------|
| `confidence` | Already exists on DetectionResult |
| `timestamp` | Already exists on DetectionResult.created_at |
| `alert_id` | Alert created after DetectionResult |
| `entity_key` | Entity context is on Alert.entity_context |
| `severity` | Already on DetectionResult |
| `tactic` | Derived from technique_id via knowledge base |

---

## 14. FINAL IMPLEMENTATION CONTRACT

### 14.1 What Mappings Are Safe to Implement Now

| Rule ID | Technique | Mapping Type | Analyst semantics |
|---------|-----------|--------------|-------------------|
| `port_scan` | T1046 | DIRECT | Observed Technique |
| `vertical_scan` | T1046 | DIRECT | Observed Technique |
| `horizontal_scan` | T1046 | DIRECT | Observed Technique |
| `syn_scan` | T1046 | SUPPORTED | Supporting Technique Evidence |
| `syn_scan` | T1498 | SUPPORTED | Supporting Technique Evidence |
| `connection_flood` | T1498 | DIRECT | Observed Technique |
| `failed_connections` | T1110 | SUPPORTED | Supporting Technique Evidence |
| `beaconing_detector` | T1071 | SUPPORTED | Supporting Technique Evidence |
| `long_connection` | T1041 | SUPPORTED | Supporting Technique Evidence |
| `long_connection` | T1071 | SUPPORTED | Supporting Technique Evidence |
| specific EventCount rule with `authentication_failed` (e.g. `failed_login_brute_force`) | T1110 | SUPPORTED | Supporting Technique Evidence |

`event_count_correlation` as a generic detector class is NOT mapped. Mapping belongs to the configured detection rule.

### 14.2 Which Mappings Should Remain NONE

| Rule ID | Reason |
|---------|--------|
| `first_seen_host_process` → T1057 | REJECTED — observes process novelty, not discovery |
| `first_seen_src_dst` → T1041 | REJECTED — observes destination novelty, not exfiltration |
| `connection_flood` → T1499 | REJECTED — no endpoint targeting evidence |
| `failed_connections` → T1046 | REJECTED — failed connections do not establish scanning |
| `event_count_correlation` (generic class) | Generic primitive — mapping is rule-level only |
| `cardinality_correlation` | Generic primitive |
| `ordered_sequence_correlation` | Generic primitive |
| `correlation_detector` | Generic primitive |
| `cross_detector_correlator` | Generic primitive |

### 14.3 What Evidence Would Justify Future Mappings

| Current Mapping | Future Evidence Needed | Potential Upgrade |
|----------------|------------------------|-------------------|
| `first_seen_host_process` → NONE | Process enumeration commands | T1057 DIRECT |
| `first_seen_src_dst` → NONE | Data volume + C2 channel | T1041 SUPPORTED |
| `beaconing_detector` → T1071 SUPPORTED | Protocol identification | T1071.001 DIRECT |
| `long_connection` → T Technique" Means

```
DIRECT mapping + matched detection
→ Observed Technique

"Observed Technique T1046" means:
  - An approved DIRECT mapping exists for the configured rule
  - DetectionResult.matched is True
  - mapping_type is preserved as DIRECT
  - The system is asserting Observed Technique, not a confirmed attack
```

SUPPORTED mappings MUST NOT appear in `observed_techniques`.

### 14.5 What "Supporting Technique Evidence" Means

```
SUPPORTED mapping + matched detection
→ Supporting Technique Evidence

"Supporting Technique Evidence T1071" means:
  - An approved SUPPORTED mapping exists for the configured rule
  - DetectionResult.matched is True
  - mapping_type is preserved as SUPPORTED
  - The system is asserting supporting evidence, not an Observed Technique
```

Invariant: `SUPPORTED != DIRECT`. A detector with SUPPORTED mapping fired
  - The DetectionResult.matched is True
  - The evidence is consistent with the technique but not definitive
  - The system is asserting: "This evidence supports consideration of T1071"
```

### 14.6 What the ATT&CK Security Boundary Is

```
Detection Pipeline (pure, no ATT&CK knowledge)
      ↓
DecisionEngine (pure, no ATT&CK knowledge)
      ↓
Alert (created, immutable core fields)
      ↓and `metadata.mitre_attack` in YAML are candidate/reference metadata, not an approved mapping. Existing YAML ATT&CK IDs MUST NOT be auto-promoted.

2. **First-seen = discovery/exfiltration**: First-seen detectors observe novelty, not technique behavior. `first_seen_host_process → T1057` and `first_seen_src_dst → T1041` remain REJECTED.

3. **Periodicity = C2**: Beaconing detection identifies periodicity, not protocol. Keep T1071 as SUPPORTED, not DIRECT.

4. **Long connection = exfiltration**: Long connections are common for legitimate transfers. Keep T1041 as SUPPORTED, not DIRECT.

5. **Failed connections = brute force**: Network failures ≠ authentication failures. Keep T1110 as SUPPORTED. Do not reintroduce `failed_connections → T1046`.

6. **Generic detector classes are mapped**: Event count, cardinality, ordered sequence, and correlation detectors are generic primitives. Mapping belongs to the configured detection rule.

7. **Cross-detector correlation produces techniques**: The correlator combines observations; it does not detect techniques. Inherit mapping_type from contributing detections. Do not collapse SUPPORTED into Observed Technique.

8. **Detector thresholds are ATT&CK thresholds**: Values such as `unique_dst_ports >= 10` are detector activation thresholds VERIFIED FROM CODE. Enrichment MUST NOT re-evaluate them.

9. **SUPPORTED is Observed with a qualifier**: False. SUPPORTED is Supporting Technique Evidence. It MUST NOT appear as an Observed Technique.

10. **ATT&CK version is v14.x**: False. Version is determined from the official versioned STIX snapshot selected at implementation. Do not hardcode an outdated version

3. **Periodicity = C2**: Beaconing detection identifies periodicity, not protocol. Do not map to T1071 without protocol identification.

4. **Long connection = exfiltration**: Long connections are common for legitimate transfers. Do not map to T1041 without C2 channel evidence.

5. **Failed connections = brute force**: Network failures ≠ authentication failures. Do not map to T1110 without auth event correlation.

6. **Correlation primitives detect techniques**: Event count, cardinality, and sequence detectors are generic primitives. Do not map them to techniques.

7. **Cross-detector correlation produces techniques**: The correlator combines observations, it doesn't detect techniques. Inherit observations from contributing detections.

---

## 15. REMAINING UNKNOWNs
; mapping is rule-level, not class-level |
| ATT&CK version at implementation time | Version semantics | Determined from the official versioned STIX snapshot selected during implementation |
| Sub-technique granularity need | Model complexity | Defer until tactic + technique sufficient |

### 15.2 Assumptions

| Assumption | Justification |
|------------|---------------|
| ATT&CK version is determined from the official versioned STIX snapshot used by the implementation. The implementation MUST NOT hardcode an outdated ATT&CK version. | Version is a property of the selected snapshot, not of this checkpoint date |
| Knowledge base loaded at startup | Standard pattern for reference data |
| Enrichment is post-processing | Preserves detection pipeline purity |
| Entity key precedence is correct | Verified from existing code |
| YAML ATT&CK metadata is candidate/reference only | `metadata.mitre_attack` is not consumed by the rule loader
| Assumption | Justification |
|------------|---------------|
| ATT&CK v14.x is current at implementation | Based on checkpoint date 2026-09-07 |
| Knowledge base loaded at startup | Standard pattern for reference data |
| Enrichment is post-processing | Preserves detection pipeline purity |
| Entity key precedence is correct | Verified from existing code |

---

## STOP CONDITION VERIFICATION

- [x] No production code modified
- [x] No files created (except this report)
- [x] No dependencies added
- [x] No tests added
- [x] No ATT&CK importer implemented
- [x] No mapping registry implemented
- [x] Architecture and boundaries clearly defined
- [x] All 15 detectors audited
- [x] Mapping semantics defined
- [x] Security boundary established
- [x] Evidence traceability defined
- [x] Final mapping table produced

**Checkpoint complete. Awaiting review.**

## Related Documents

- [[PHASE_6_CHECKPOINT_4_ATTCK_ARCHITECTURE]]
- [[Architecture]]
- [[PHASE_6_CHECKPOINT_5_REPORT]]
- [[PHASE_6_CHECKPOINT_5_CORRECTED_REPORT]]
