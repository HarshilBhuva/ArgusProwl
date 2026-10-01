# PHASE 4.6B REPORT — ENVIRONMENTAL PREVALENCE + THREAT INTELLIGENCE

## Executive Summary
Phase 4.6B implements the two bounded, offline-first contextual signal providers required for Threat Hunter's **Context & Intelligence Layer**: `EnvironmentPrevalenceTracker` and `InMemoryThreatIntelProvider`.

This phase provides **CONTEXT SIGNALS ONLY**. No evidence fusion, risk scoring modifications, detector changes, or external API integrations were introduced.

---

## 1. Audit Findings & Reused Infrastructure
Prior to implementation, existing domain models and primitives were audited:

- **Reused Data Contracts (`app.models.context`)**:
  - `PrevalenceResult`: Reused directly as the immutable contract for destination prevalence queries (`dest_host_count`, `process_dest_count`, `is_rare_destination`, `is_environment_wide`).
  - `ThreatIntelReputation` & `ThreatIntelVerdict`: Reused directly for indicator lookup responses.
- **Reused Telemetry Envelopes (`app.models.normalized_event`)**:
  - `NormalizedEvent`: Handled via `record_event()` helper method without modifying the normalized schema or parsers.
- **Reused Project State Primitives**:
  - Standard library `collections.OrderedDict` for bounded LRU eviction.
  - `collections.deque` for bounded per-key observation queues.
  - `threading.Lock` for thread-safe state access.
  - `datetime` (UTC enforced) and `ipaddress.ip_address` validation.

---

## 2. Prevalence Tracker Design (`app/intelligence/prevalence.py`)

The `EnvironmentPrevalenceTracker` tracks how common a network destination (or process+destination pair) is across internal monitored hosts within a sliding time window.

### Key Architectural Characteristics:
- **Identity Keys**:
  - Destination key: `(dst_ip, dst_port)` or `(domain, dst_port)` (or without port if port is None/0). Ports are explicitly preserved to distinguish distinct services on the same host (e.g. `203.0.113.10:443` vs `203.0.113.10:8443`).
  - Process+Destination key: `(process_name, destination_key)`.
  - Host identity: Derived from `hostname` or `src_ip`.
- **Unique-Host Semantics**:
  - Prevalence counts represent unique source host identities (`dest_host_count = len(unique_hosts)`).
  - Multiple connections from Host A to Destination X increase observation depth but keep `dest_host_count == 1`.
- **Idempotency & Duplicate Protection**:
  - Telemetry re-delivery sharing `event_id` or `source_record_id` (e.g. Zeek `uid`) is ignored during bucket insertion.
- **Cold-Start Protection**:
  - A destination seen once during system startup does NOT automatically trigger `is_rare_destination = True`.
  - `is_rare_destination` requires a minimum total environment observations baseline (`min_observations`, default = 10) before rarity classification is enabled.
- **Classification Boundaries**:
  - `is_rare_destination`: `has_enough_warmup and 0 < dest_host_count < rare_threshold` (default `rare_threshold = 3`).
  - `is_environment_wide`: `dest_host_count >= environment_wide_threshold` (default `environment_wide_threshold = 50`).
- **Bounded State & Eviction**:
  - `max_destinations` (default 10,000) & `max_process_destinations` (default 10,000): LRU evicted via `OrderedDict.popitem(last=False)`.
  - `max_hosts_per_key` (default 1,000): Bounded `deque` per tracked key.
  - `window_duration` (default 1 hour): Sliding window expiration purges observations older than `now - window_duration`.

---

## 3. Threat Intelligence Design (`app/intelligence/threat_intel.py`)

The threat intelligence module provides a minimal, bounded interface for local indicator lookups.

### Key Architectural Characteristics:
- **Provider Protocol (`ThreatIntelProvider`)**:
  - Standard `Protocol` defining `lookup_ip(ip: str)` and `lookup_domain(domain: str)`.
- **In-Memory Implementation (`InMemoryThreatIntelProvider`)**:
  - Offline-first provider holding explicit in-memory mappings (`ip_reputations` and `domain_reputations`).
- **First-Class UNKNOWN Verdict**:
  - Missing indicators return `ThreatIntelReputation(verdict=UNKNOWN, confidence=0.0)` instead of `BENIGN` or `MALICIOUS`.
  - Distinguishes "no intelligence available" from "confirmed benign".
- **Strictly Offline & Fast**:
  - Zero network calls (no HTTP, DNS, WHOIS, sockets, threads, or retries).
  - Fast $O(1)$ dictionary lookups with normalized domain names (lowercased, whitespace-stripped, trailing dots removed) and IP validation via `ipaddress`.
- **Immutability**:
  - Returned `ThreatIntelReputation` records are frozen dataclasses matching Phase 4.6A standards.

---

## 4. Test Suite & Validation Results

Two focused unit test suites were added in `tests/`:

1. **`tests/test_prevalence.py` (13 unit tests)**:
   - `test_basic_counting`: Unique host counting (`dest_host_count`).
   - `test_repeated_host`: Repeated connections from same host do not inflate count.
   - `test_multiple_processes`: Process+Destination host counting (`process_dest_count`).
   - `test_rare_destination_boundaries`: Rarity threshold boundary checks (`threshold - 1` vs `threshold`).
   - `test_environment_wide_boundaries`: Widespread threshold boundary checks (`threshold - 1` vs `threshold`).
   - `test_multiple_destinations_isolation`: State isolation between destinations.
   - `test_duplicate_delivery`: Idempotency with `event_id` and `source_record_id`.
   - `test_expiration`: Sliding window TTL expiration.
   - `test_capacity_eviction`: LRU eviction of destinations and bounded deque host capacity.
   - `test_cold_start_protection`: Cold start warmup check (`min_observations`).
   - `test_record_event_integration`: Integration with `NormalizedEvent`.
   - `test_port_separation`: Port distinction on destination keys.
   - `test_clear_and_validation`: `clear()`, `total_observations`, and initialization validation.

2. **`tests/test_threat_intel.py` (8 unit tests)**:
   - `test_known_malicious_ip`: Malicious verdict, confidence, and categories.
   - `test_known_benign_domain`: Benign verdict and categories.
   - `test_suspicious_verdict`: Suspicious verdict lookup.
   - `test_unknown_indicator`: Missing indicator returns `UNKNOWN` (confidence 0.0).
   - `test_case_and_whitespace_normalization`: Domain case and whitespace normalization.
   - `test_no_network_local_only`: Local lookup without network access.
   - `test_immutability_of_returned_reputation`: Mutation attempts on frozen objects raise error.
   - `test_add_reputation_validation`: Input validation on IP formatting and record types.

---

## 5. Full System Regression Results

Executed full validation pipeline:

```bash
.venv/bin/pytest -q
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

- **Baseline Tests**: 593 / 593 passed.
- **Final Test Suite**: 614 / 614 passed (593 existing + 21 new).
- **Compilation**: Clean (0 errors).
- **Configuration Validation**: Valid (`config/default.yaml`).
- **Health Check**: System Healthy.
- **Git Diff**: Clean formatting.

---

## 6. Scope Confirmation
We explicitly confirm that **NO**:
- Modifications to `BeaconingDetector`, `CorrelationDetector`, `TemporalEngine`, `DecisionEngine`, or `AlertManager`
- Modifications to confidence scores, detection thresholds, or severity mapping
- Evidence fusion or risk adjustment algorithms
- External HTTP APIs (VirusTotal, AbuseIPDB, MISP, OpenCTI, STIX/TAXII)
- DNS lookups or WHOIS queries
- Network calls, threads, or background workers
- Databases (Redis, Elasticsearch, graph DBs)
- UI, REST endpoints, or machine learning models

were introduced in Phase 4.6B.

---

## 7. Phase 4.6C Readiness
`EnvironmentPrevalenceTracker` and `InMemoryThreatIntelProvider` supply the clean contextual facts required for Phase 4.6C:

- `EnvironmentPrevalenceTracker.get_prevalence()` produces `PrevalenceResult` instances containing `is_rare_destination` and `is_environment_wide` flags.
- `InMemoryThreatIntelProvider.lookup_ip()` / `lookup_domain()` produce `ThreatIntelReputation` instances containing `verdict`, `confidence`, and `categories`.

In **Phase 4.6C**, the `EvidenceFusionEngine` will ingest these signals along with `DetectionResult`, `NormalizedEvent`, and `EntityContext` to calculate final adjusted confidence scores and synthesize explainable `ContextualAssessment` instances.

## Related Documents

- [[PHASE4.6D_HARDENING_REPORT]]
- [[PHASE4.6A_REPORT]]
- [[PHASE4.6C_REPORT]]
- [[PHASE4.6_RESEARCH]]
- [[PHASE4.6D_REPORT]]
