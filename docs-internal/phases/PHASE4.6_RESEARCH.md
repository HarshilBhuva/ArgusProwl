# PHASE 4.6 — RESEARCH & ARCHITECTURE DESIGN: CONTEXT & INTELLIGENCE LAYER

## 1. Executive Summary

Phase 4.6 establishes the strategic architecture for Threat Hunter's **Context & Intelligence Layer**.

Threat Hunter is **NOT** intended to be another SIEM, network IDS (like Suricata), protocol decoder (like Zeek), log collector, or ATT&CK matrix checkbox list. Mature open-source ecosystems already handle raw telemetry collection, packet analysis, signature matching, and file scanning with high efficiency.

Instead, Threat Hunter operates as an **analytical reasoning layer** above existing telemetry and detection engines. It ingests normalized security events and raw detection signals, enriches them with local environmental context and threat intelligence, fuses supporting and contradictory evidence, and generates explainable, actionable assessments that answer the core analyst question:

> **"Why is this activity suspicious, what evidence supports that conclusion, what contradicts it, and what should I investigate next?"**

This document presents a research-backed architecture design, a Build-vs-Integrate matrix, a minimal context model, an explainable evidence-fusion framework, a false-positive reduction strategy, and a focused implementation plan centered on a initial C2 / Beaconing use case.

---

## 2. Current Threat Hunter Capabilities & Baseline Architecture

As of Phase 4.5B, Threat Hunter possesses a robust, bounded, and high-performance detection pipeline:

- **Source-Neutral Telemetry Normalization (`NormalizedEvent`)**: Unified schema handling Zeek (`conn.log`), Suricata (`EVE JSON`), Sysmon (EventIDs 1, 3), Linux Auditd, and Windows Event Logs.
- **Stateful Behavioral & Temporal Engine (`TemporalEngine`, `BeaconingDetector`)**: Bounded sliding window tracking, FFT/autocorrelation periodicity scoring, host tuple isolation `(src_ip, dst_ip, dst_port)`, duplicate event filtering, and score saturation prevention.
- **Process & Network Correlation (`EndpointCorrelator`)**: Bounded in-memory correlation associating process execution context (name, PID, command line, user) with network observations (Sysmon EventID 3 and Auditd SYSCALLs).
- **Decision Engine & Alert Management (`DecisionEngine`, `AlertDeduplicationEngine`)**: Bounded TTL-expiring alert deduplication, severity normalization based on confidence, and provider dispatch (Console / JSON).
- **Deterministic Log Replay**: Semantic equivalence between real-time streaming ingestion and offline historical log replay.

### Current Pipeline Topology:
```
Collector / Replay
        ↓
    Parsers
        ↓
 NormalizedEvent ──→ EndpointCorrelator (Process ↔ Network Binding)
        ↓
FeatureExtractor & TemporalEngine
        ↓
 DetectionManager (Detectors: Beaconing, Scans, Floods)
        ↓
 DetectionResult (Raw rule match + structured evidence)
        ↓
 DecisionEngine (Deduplication, Cooldown, Severity Normalization)
        ↓
 AlertManager (Provider Dispatch)
```

---

## 3. Existing Ecosystem Analysis

To avoid reinventing mature tooling, we analyzed the roles, strengths, and limitations of existing open-source security technologies:

### 3.1 Network Telemetry & Intrusion Detection
- **Zeek (formerly Bro)**: High-performance Network Security Monitoring (NSM) framework. Generates rich, structured transaction metadata (`conn.log`, `dns.log`, `ssl.log`, `http.log`). *Strength*: Protocol parsing and network telemetry. *Limitation*: No native stateful process attribution or signature NIDS engine.
- **Suricata**: Multi-threaded Network Intrusion Detection/Prevention System (NIDS/NIPS). Matches packet payloads against signature rulesets (Emerging Threats, Snort). *Strength*: Fast payload signature matching. *Limitation*: Lack of multi-day temporal state tracking across sliding windows; weak host process attribution.

### 3.2 Endpoint Telemetry & Host Monitoring
- **Sysmon & Linux Auditd**: OS kernel-level event telemetry agents logging process creation, network connections, file access, and process injection. *Strength*: Authoritative process identity and network binding. *Limitation*: Local scope; no multi-host correlation or network behavioral analytics.
- **Wazuh**: Open-source HIDS/XDR platform. *Strength*: Log collection, FIM, vulnerabilities, XML rule evaluation. *Limitation*: Rule evaluation relies on field equality/regex without multi-signal evidence fusion or contradictory signal analysis.

### 3.3 Security Platforms & Rule Ecosystems
- **Security Onion / Elastic Security / OpenSearch**: Turnkey NSM/SIEM platforms bundling Zeek, Suricata, Stenographer, and Elastic/OpenSearch. *Strength*: Scalable indexing and UI dashboards. *Limitation*: Query-centric matching (EQL/Lucene). Detects static matches; does not natively fuse contradictory evidence or output structured analyst investigation guidance without manual analyst effort.
- **Sigma**: Generic YAML detection rule format for log searches. *Strength*: Cross-platform rule translation. *Limitation*: Designed for single-event pattern matching; incapable of complex temporal state tracking or evidence fusion.
- **YARA**: String and pattern matching tool for malware identification. *Strength*: Static payload and file scanning. *Limitation*: Restricted to static files/memory binaries; non-applicable to stream telemetry.

### 3.4 Threat Intelligence Feeds & Reputations
- **Feeds & Reputations (MISP, OpenCTI, AbuseIPDB, AlienVault OTX, VirusTotal)**: Aggregators of indicator IoCs (IPs, domains, hashes). *Strength*: Global threat context. *Limitation*: High false-positive rate, rapid decay, and absence of local environment baseline context.

---

## 4. Tool Comparison & Build-vs-Integrate Matrix

| Capability | Existing Tool | Maturity | Build Ourselves? | Integrate? | Justification & Architectural Boundary |
|---|---|---|---|---|---|
| **Network Signature IDS** | Suricata | High | **NO** | **YES** | Suricata is an industry standard for payload signature matching. Ingest Suricata EVE alerts. |
| **Network Telemetry & Protocol Parsing** | Zeek | High | **NO** | **YES** | Zeek protocol decoders are peerless. Ingest Zeek `conn.log`, `dns.log`, `ssl.log`. |
| **Endpoint Telemetry & Process Binding** | Sysmon / Auditd | High | **NO** | **YES** | OS kernel drivers provide authoritative process execution context. |
| **File / Memory Scanning** | YARA | High | **NO** | **YES** | YARA is specialized for static file analysis. Defer integration until file analysis is needed. |
| **Static Log Search Rules** | Sigma | High | **NO** | **YES** | Support importing Sigma rule definitions into static match detectors if requested. |
| **Threat Intelligence Feeds** | External Feeds / STIX | Medium | **Limited** | **YES** | Do not maintain or scrape feeds. Consume via bounded local caching interface (`ThreatIntelProvider`). |
| **Behavioral Temporal Analytics** | Threat Hunter (Current) | High | **YES** | **--** | Core differentiator. Sliding-window FFT/autocorrelation periodicity for C2/beaconing. |
| **Multi-Signal Evidence Fusion** | Threat Hunter (Phase 4.6) | Low/Med in ecosystem | **YES** | **--** | **Core Product Opportunity**. Combine behavioral scores, network/process attribution, threat intel, and contradictory evidence. |
| **Local Environment Prevalence Baseline** | Threat Hunter (Phase 4.6) | Low in ecosystem | **YES** | **--** | **Core FP Reduction**. Track host/destination/process frequency in local environment to downgrade common benign traffic. |
| **Explainable Analyst Assessment & Pivots** | Threat Hunter (Phase 4.6) | Fragmented | **YES** | **--** | **Core Product Opportunity**. Generate structured narrative detailing *Why*, supporting/contradicting evidence, and next pivots. |

---

## 5. Analyst Pain Points & Product Gap Analysis

### 5.1 The Core Analyst Pain
Security Operations Centers (SOCs) and Threat Hunters operate under heavy cognitive overload caused by:
1. **Alert Fatigue & Disconnected Telemetry**: A single suspicious connection triggers a Suricata alert, a Zeek `conn.log` entry, and a Sysmon EventID 3 log. Analysts must spend 15–30 minutes manually querying multiple tools to unify host, process, network, and reputation context.
2. **Additive-Only Scoring**: SIEMs typically sum alert severities ($A + B = \text{Critical}$). They fail to adjust risk downwards when strong contradictory evidence is present (e.g. periodic traffic to a known Microsoft CDN from a signed OS process seen on 5,000 internal hosts).
3. **Opaque "Black Box" Alerts**: Rules trigger with titles like `SUSPICIOUS_BEACON_DETECTED (Score: 0.85)` without providing:
   - What specific evidence led to this score?
   - What evidence was evaluated that contradicted suspicion?
   - What local baseline context exists?
   - What specific investigation pivots the analyst should execute next.

### 5.2 The Product Gap for Threat Hunter
The gap between raw security telemetry and an actionable analyst decision is **Contextual Reasoning & Explainable Evidence Fusion**.

```
[ Zeek Metadata ] ──┐
[ Suricata NIDS ]  ├──→ NormalizedEvent ──→ Detection Engines ──→ Raw DetectionResult
[ Sysmon Telemetry] ──┘                                                │
                                                                       ▼
                                                          ┌─────────────────────────┐
                                                          │ THREAT HUNTER 4.6       │
                                                          │ Intelligence Layer      │
                                                          ├─────────────────────────┤
                                                          │ • Environmental Context │
                                                          │ • Threat Intel Lookup   │
                                                          │ • Evidence Fusion (+/-) │
                                                          │ • False Positive Filter │
                                                          │ • Analyst Explanation   │
                                                          └─────────────────────────┘
                                                                       │
                                                                       ▼
                                                            ContextualAssessment
                                                            (Why, Evidence, Pivots)
```

---

## 6. Minimal Context Model

To maintain Threat Hunter's architectural tenets (`simple -> explicit -> testable -> bounded`), we avoid graph databases, distributed ORMs, or complex entity hierarchies.

We define three lightweight dataclasses in `app/models/context.py`:

### 6.1 Entity Context (`EntityContext`)
Identifies the subject entities involved in a detection:
- `host`: `str | None` (e.g. `workstation-23`)
- `process_name`: `str | None` (e.g. `powershell.exe`)
- `pid`: `int | None`
- `username`: `str | None`
- `src_ip`: `str | None`
- `dst_ip`: `str | None`
- `dst_port`: `int | None`
- `domain`: `str | None`

### 6.2 Environmental Prevalence State (`PrevalenceState`)
Bounded in-memory tracking of entity rarity across the monitored environment:
- `dest_host_count`: `int` (Number of unique internal hosts contacting `dst_ip` / `domain` in window)
- `process_dest_count`: `int` (Number of unique hosts where `process_name` contacts `dst_ip`)
- `is_rare_destination`: `bool` (True if `dest_host_count < threshold`, e.g., $< 3$ hosts)
- `is_environment_wide`: `bool` (True if `dest_host_count >= threshold`, e.g., $\ge 50$ hosts)

### 6.3 Threat Intelligence Reputation (`ThreatIntelReputation`)
Bounded result of indicator lookups:
- `indicator`: `str` (IP, Domain, Hash)
- `verdict`: `str` (`UNKNOWN`, `BENIGN`, `SUSPICIOUS`, `MALICIOUS`)
- `confidence`: `float` ($0.0$ to $1.0$)
- `categories`: `tuple[str, ...]` (e.g. `("c2", "botnet")`)
- `source`: `str`

---

## 7. Explainable Evidence Fusion Model

Threat Hunter uses a deterministic, transparent evidence-fusion model that explicitly segregates **Supporting Evidence** from **Contradictory Evidence**.

### 7.1 Evidence Structure
Each evidence item is an instance of `FusionEvidence`:
```python
@dataclass(frozen=True, slots=True)
class FusionEvidence:
    evidence_type: EvidenceType  # SUPPORTING or CONTRADICTORY
    category: str               # "temporal", "attribution", "prevalence", "reputation"
    description: str            # Human-readable sentence
    weight: float               # Magnitude [-1.0, +1.0]
    metadata: dict[str, Any]    # Bounded key-value evidence context
```

### 7.2 Fusion Scoring Algorithm
1. **Base Detector Confidence**: Start with raw detector confidence $C_{\text{base}} \in [0.0, 1.0]$ (e.g., Beaconing detector score $0.85$).
2. **Supporting Adjustments**: Add positive weights $W_{\text{sup}} = \sum w_i$ for supporting factors:
   - Process/Network correlation present: $+0.10$
   - Destination rare in environment ($< 3$ hosts): $+0.15$
   - Known malicious Threat Intel indicator: $+0.25$
   - Unsigned/suspicious process path: $+0.10$
3. **Contradictory Adjustments**: Subtract weights $W_{\text{con}} = \sum |w_j|$ for contradictory factors:
   - Destination environment-wide ($\ge 50$ hosts, e.g. CDN/OS updates): $-0.40$
   - Known benign enterprise domain (e.g., `*.microsoft.com`, `*.amazonaws.com`): $-0.35$
   - Known benign threat intel verdict: $-0.30$
   - Expected OS system process in standard directory: $-0.10$
4. **Bounded Saturation & Severity Mapping**:
   $$\text{Final Score} = \min\left(1.0, \max\left(0.0, C_{\text{base}} + W_{\text{sup}} - W_{\text{con}}\right)\right)$$
   - $\text{Final Score} < 0.30 \implies \text{INFORMATIONAL / BENIGN}$
   - $0.30 \le \text{Final Score} < 0.60 \implies \text{LOW / MEDIUM}$
   - $0.60 \le \text{Final Score} < 0.85 \implies \text{HIGH (SUSPICIOUS)}$
   - $\text{Final Score} \ge 0.85 \implies \text{CRITICAL (MALICIOUS)}$

---

## 8. False-Positive Reduction Strategy

False positives ruin analyst trust. Phase 4.6 treats false-positive reduction as a first-class architectural requirement:

1. **Environmental Destination Prevalence Tracking (`PrevalenceTracker`)**:
   - Maintain a bounded LRU sliding window tracking `(dst_ip, dst_port)` and `domain` frequency across hosts.
   - If an outbound connection is periodic (e.g., telemetry software, NTP, software updater) but contacted by 100+ internal workstations, the prevalence score automatically adds a strong **Contradictory Evidence** weight, suppressing the alert or reducing severity to `INFORMATIONAL`.
2. **Known-Infrastructure & Allowlist Classification**:
   - Maintain explicit, configurable benign category rules (e.g., Cloud CDNs, OS update servers, internal domain controllers).
3. **Process Execution Context Verification**:
   - Differentiate process execution paths (e.g., `C:\Windows\System32\svchost.exe` vs `C:\Users\Public\svchost.exe`).
4. **Duplicate Signal Fusion**:
   - When multiple detectors (e.g., `BeaconingDetector` and `ConnectionFloodDetector`) evaluate the same event window, fuse them into a single `ContextualAssessment` rather than generating separate disconnected alerts.

---

## 9. Analyst Explanation & Investigation Pivots

For every evaluated detection, Threat Hunter produces an explainable narrative and specific investigation pivots:

### Sample Analyst Output Experience:
```markdown
### ASSESSMENT: SUSPICIOUS (Score: 0.85 / Confidence: 0.90)
Rule: DET-NET-004 (C2 Beaconing Detection)

WHY THIS IS SUSPICIOUS:
Host 'workstation-23' initiated 24 outbound connections to '203.0.113.50:8443' via process 'powershell.exe' (PID: 4820) displaying strict periodic timing (~60s interval, low variance).

ENTITIES:
• Host: workstation-23 (192.168.1.105)
• Process: powershell.exe (PID: 4820, User: ACME\jdoe)
• Command Line: powershell.exe -nop -w hidden -enc aWYo...
• Destination: 203.0.113.50:8443 (Domain: Unknown)

SUPPORTING EVIDENCE:
• [Temporal] High periodic beaconing score (0.85) across 24 connection events.
• [Attribution] Network connection correlated to process 'powershell.exe' (PID 4820).
• [Prevalence] Destination '203.0.113.50' is RARE in local environment (seen on only 1 host).

CONTRADICTORY EVIDENCE:
• [Reputation] Destination IP has no known malicious reputation in local threat intel cache.

RECOMMENDED INVESTIGATION PIVOTS:
1. Process Ancestry: Inspect parent process of PID 4820 on 'workstation-23'.
2. Script Decoding: Decode base64 command line argument 'aWYo...'.
3. Environment Search: Search for other hosts establishing connections to port 8443.
4. DNS History: Inspect DNS queries from 'workstation-23' immediately preceding connection.
```

---

## 10. Non-UI Requirement Compliance

Phase 4.6 strictly focuses on backend intelligence models, evidence fusion algorithms, context state management, and explainable structured data output.

**Out of Scope for Phase 4.6:**
- Web frontends, dashboards, or React/Vue applications.
- REST/GraphQL API servers.
- Graph databases (e.g. Neo4j) or distributed SIEM engines.
- Multi-tenant case management platforms.

All assessments are rendered as structured data objects (`ContextualAssessment`) and clean, copyable text formatted for chat, console logging, or CLI report outputs.

---

## 11. Integration Boundaries & Abstractions

To prevent over-engineering while enforcing isolation for testing, we define three explicit interfaces:

### 11.1 `ThreatIntelProvider` Interface
```python
class ThreatIntelProvider(Protocol):
    """Bounded lookup interface for threat intelligence indicators."""
    def lookup_ip(self, ip: str) -> ThreatIntelReputation: ...
    def lookup_domain(self, domain: str) -> ThreatIntelReputation: ...
```
*Implementations*: `InMemoryThreatIntelProvider` (for fast tests and local static lists).

### 11.2 `PrevalenceTracker` Component
```python
class EnvironmentPrevalenceTracker:
    """Bounded sliding window tracking entity prevalence across hosts."""
    def record_connection(self, src_ip: str, dst_ip: str, domain: str | None = None) -> None: ...
    def get_prevalence(self, dst_ip: str, domain: str | None = None) -> PrevalenceState: ...
```

### 11.3 `EvidenceFusionEngine` Core Service
```python
class EvidenceFusionEngine:
    """Combines raw DetectionResults with contextual signals into ContextualAssessments."""
    def fuse(
        self,
        detection_result: DetectionResult,
        event: NormalizedEvent,
        process_context: ProcessIdentity | None,
        prevalence: PrevalenceState,
        reputation: ThreatIntelReputation,
    ) -> ContextualAssessment: ...
```

---

## 12. First Realistic Implementation Use Case: C2 / Beaconing Investigation

To validate the intelligence layer, Phase 4.6 focuses on a single, high-value end-to-end use case: **C2 Beaconing Detection & Context Fusion**.

### End-to-End Execution Flow:
```
1. Telemetry Ingestion:
   Zeek conn.log / Suricata EVE + Sysmon EventID 3
        │
2. Normalization & Correlation:
   NormalizedEvent created ──→ EndpointCorrelator registers process (powershell.exe)
        │
3. Detection Engine:
   BeaconingDetector evaluates sliding window ──→ DetectionResult (matched=True, score=0.85)
        │
4. Context & Intelligence Layer (NEW):
   • EnvironmentPrevalenceTracker checks destination prevalence (1 host -> Rare)
   • ThreatIntelProvider looks up destination IP (Unknown / Neutral)
   • EvidenceFusionEngine combines signals:
     - Base Beaconing: 0.85
     - Process Correlation: +0.10
     - Destination Rarity: +0.15
     - Threat Intel Neutral: 0.00
     - Net Score: 0.90 (CRITICAL / SUSPICIOUS)
        │
5. Explainable Assessment Output:
   Generates ContextualAssessment containing structured supporting/contradicting
   evidence lists and 4 actionable investigation pivots.
```

---

## 13. Explicit Non-Goals

Threat Hunter explicitly will **NOT**:
1. Re-implement packet capture, PCAP decoding, or payload signature engines (Suricata/Zeek job).
2. Re-implement file YARA scanners or memory dump inspection tools.
3. Build or scrape external Threat Intelligence feeds directly within core engine code.
4. Build a generic distributed graph database or SIEM index.
5. Attempt 100% MITRE ATT&CK TTP coverage natively.
6. Introduce machine learning (ML) models that lack deterministic explainability.

---

## 14. Architecture Risks & Mitigations

| Risk | Impact | Mitigation Strategy |
|---|---|---|
| **Memory growth in prevalence tracking** | High memory usage on high-throughput networks | Enforce strict LRU bounded capacity (`max_destinations=10000`) and TTL expiry. |
| **Cold start in prevalence tracking** | Initial false positives before baseline is established | Require a minimum host sample count or initial warmup window before marking destinations rare. |
| **Threat Intel API latency/failures** | Pipeline bottlenecks during network lookups | All Threat Intel lookups must be asynchronous/non-blocking with local in-memory LRU caching and instant fallback to `UNKNOWN`. |
| **Over-complicating evidence weights** | Non-deterministic or confusing scores | Keep weights simple, explicit, statically configured, and fully logged in evidence entries. |

---

## 15. Recommended Phase 4.6 Implementation Plan

We recommend breaking Phase 4.6 implementation into 4 focused sub-phases:

### Phase 4.6A — Core Context & Intelligence Data Models
- Implement `app/models/context.py` containing `EntityContext`, `PrevalenceState`, `ThreatIntelReputation`, `FusionEvidence`, and `ContextualAssessment`.
- Write unit tests verifying dataclass immutability, post-init validation, serialization, and schema constraints.

### Phase 4.6B — Environmental Prevalence & Threat Intel Abstractions
- Implement `EnvironmentPrevalenceTracker` with bounded sliding window host state in `app/intelligence/prevalence.py`.
- Implement `ThreatIntelProvider` protocol and `InMemoryThreatIntelProvider` in `app/intelligence/threat_intel.py`.
- Unit test prevalence window tracking, host counts, LRU eviction, and lookup caching.

### Phase 4.6C — Explainable Evidence Fusion Engine
- Implement `EvidenceFusionEngine` in `app/intelligence/fusion.py`.
- Implement deterministic score calculation, supporting/contradictory evidence sorting, and automated narrative/pivot generation.
- Unit test evidence fusion logic against diverse scenarios (high beaconing + rare destination vs. high beaconing + environment-wide CDN).

### Phase 4.6D — Pipeline Integration & C2 Beaconing Acceptance Test
- Integrate `EvidenceFusionEngine` into `DecisionEngine` or pipeline workflow.
- Create comprehensive end-to-end integration test (`test_phase46_c2_intelligence_acceptance.py`) demonstrating raw telemetry → beaconing detection → process binding → prevalence check → evidence fusion → explainable assessment output.
- Verify pre-completion check suite (`compileall`, `pytest`, `validate-config`, `health`, `git diff`).

---

## 16. What Should NOT Be Implemented Yet

1. Do NOT build any web UI, React frontend, or REST API endpoints.
2. Do NOT build external STIX/TAXII network pollers or live API integration with external threat intel vendors (keep to in-memory/mock providers for now).
3. Do NOT modify existing stable detectors or change baseline detection thresholds.
4. Do NOT attempt multi-host attack chain correlation across days/weeks; restrict context windows to active temporal bounds.

---

## 17. Final Decision Matrix

```
BUILD (Phase 4.6 Core Focus):
• Bounded Environmental Prevalence Tracker (app/intelligence/prevalence.py)
• Threat Intelligence Provider Interface & In-Memory Cache (app/intelligence/threat_intel.py)
• Explainable Evidence Fusion Engine (app/intelligence/fusion.py)
• Contextual Assessment & Explanation Models (app/models/context.py)
• Beaconing C2 Intelligence Integration Use Case

INTEGRATE (Ingestion & External References):
• Suricata EVE signature detections
• Zeek conn/dns/ssl metadata logs
• Sysmon / Auditd process & network telemetry logs
• Static Threat Intel indicator lists (IP / Domain reputation)

DEFER (Future Phases):
• YARA file scanning engine integration
• Sigma rule import/translation parser
• Multi-stage long-term incident graph correlation

DO NOT BUILD (Out of Scope):
• Web UI / React Dashboards / Case Management Platform
• Distributed SIEM / Elasticsearch clone / Graph Database
• Proprietary Threat Intel feed scraper
• Opaque / Non-deterministic Machine Learning scoring engines
```

## Related Documents

- [[Architecture]]
- [[PHASE4.6D_HARDENING_REPORT]]
- [[PHASE4.6A_REPORT]]
- [[PHASE4.6C_REPORT]]
- [[PHASE4.6D_REPORT]]
- [[PHASE4.6B_REPORT]]
