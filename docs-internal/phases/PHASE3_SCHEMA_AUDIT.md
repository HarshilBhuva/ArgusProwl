# Phase 3 Schema Audit: Collectors vs. `NormalizedEvent`

> **Date**: 2026-08-16
> **Scope**: Audit every collector against `NormalizedEvent`, identify inconsistencies, classify fields into canonical / metadata / source-specific attributes, inspect serialization and memory implications, and produce a proposed Phase 3 schema contract.
> **Files modified**: None — this is an analysis-only deliverable.

---

## Table of Contents

1. [Canonical Model Under Audit](#1-canonical-model-under-audit)
2. [Per-Collector Field Population Matrix](#2-per-collector-field-population-matrix)
3. [Identified Inconsistencies](#3-identified-inconsistencies)
4. [Serialization & Memory Implications](#4-serialization--memory-implications)
5. [Proposed Field Classification](#5-proposed-field-classification)
6. [Proposed Phase 3 Schema Contract](#6-proposed-phase-3-schema-contract)
7. [Summary of Required Changes](#7-summary-of-required-changes)

---

## 1. Canonical Model Under Audit

`app/models/normalized_event.py` — `NormalizedEvent` is a `@dataclass(frozen=True, slots=True)` with 20 fields:

| Field | Type | Default | Category (current) |
|---|---|---|---|
| `source_type` | `str` | *(required)* | identity |
| `event_type` | `str` | *(required)* | identity |
| `timestamp` | `datetime` | `now(UTC)` | canonical |
| `hostname` | `str \| None` | `None` | canonical |
| `sensor` | `str \| None` | `None` | canonical |
| `src_ip` | `str \| None` | `None` | canonical |
| `src_port` | `int \| None` | `None` | canonical |
| `dst_ip` | `str \| None` | `None` | canonical |
| `dst_port` | `int \| None` | `None` | canonical |
| `protocol` | `str \| None` | `None` | canonical |
| `username` | `str \| None` | `None` | canonical |
| `process_name` | `str \| None` | `None` | canonical |
| `command_line` | `str \| None` | `None` | canonical |
| `severity` | `Severity` | `INFO` | canonical |
| `raw_event` | `str \| dict \| None` | `None` | envelope |
| `metadata` | `dict[str, Any]` | `{}` | envelope |
| `tags` | `tuple[str, ...]` | `()` | envelope |
| `attributes` | `dict[str, Any]` | `{}` | envelope |
| `event_id` | `UUID` | `uuid4()` | envelope |
| `schema_version` | `int` | `1` | envelope |

---

## 2. Per-Collector Field Population Matrix

| Canonical field | Zeek | Suricata | Sysmon | Win EvtLog | Linux Audit |
|---|---|---|---|---|---|
| `source_type` | `"zeek"` | `"suricata"` | `"sysmon"` | `"windows_event_log"` | `"linux_audit"` |
| `event_type` | `"connection"` | 7 semantic types | 10 types | 11 types | 11 types |
| `timestamp` | ✅ from epoch | ✅ from ISO-8601 | ✅ from XML `SystemTime` | ✅ from XML `SystemTime` | ✅ from audit epoch |
| `hostname` | ❌ `None` | ✅ `host`/`hostname`/`http.hostname` | ✅ `<Computer>` | ✅ `<Computer>` | ✅ `hostname`/`node` |
| `sensor` | ❌ | ❌ | ❌ | ❌ | ❌ |
| `src_ip` | ✅ | ✅ | ✅ (EID 3 only) | ✅ `IpAddress` | ✅ `addr` |
| `src_port` | ✅ | ✅ | ✅ (EID 3 only) | ✅ `IpPort` | ❌ |
| `dst_ip` | ✅ | ✅ | ✅ (EID 3 only) | ❌ | ❌ |
| `dst_port` | ✅ | ✅ | ✅ (EID 3 only) | ❌ | ❌ |
| `protocol` | ✅ | ✅ | ✅ (EID 3 only) | ❌ | ❌ |
| `username` | ❌ | ❌ | ✅ `User` | ✅ `SubjectUserName` | ✅ `acct`/`uid`/`auid` |
| `process_name` | ❌ | ❌ | ✅ `Image` | ✅ `NewProcessName`/`ProcessName` | ✅ `exe`/`comm` |
| `command_line` | ❌ | ❌ | ✅ `CommandLine` | ✅ `CommandLine` | ✅ (assembled from `EXECVE` args) |
| `severity` | ❌ `INFO` | ❌ `INFO` | ❌ `INFO` | ❌ `INFO` | ❌ `INFO` |
| `tags` | ❌ `()` | ❌ `()` | ❌ `()` | ❌ `()` | ❌ `()` |
| `raw_event` | `str` | `str` | `str` | `str` | **`list[str]`** ⚠️ |
| `metadata` | `{}` ⚠️ | `{"collector", ...}` | `{"collector","bookmark"}` | `{"collector","channel","provider",...}` | `{"collector","audit_serial",...}` |
| `attributes` | 9 keys, **unprefixed** ⚠️ | ~15+ keys, `suricata_` prefix | all XML fields + `sysmon_*` | all XML fields + `windows_*` | all fields + `audit_*` |
| `event_id` | `uuid4()` | `uuid4()` | `uuid4()` | `uuid4()` | `uuid4()` |
| `schema_version` | `1` | `1` | `1` | `1` | `1` |

---

## 3. Identified Inconsistencies

### 3.1 — `raw_event` Type Contract Violation (Critical)

The declared type is `str | dict[str, Any] | None`, but `LinuxAuditParser.parse_group()` assigns:

```python
raw_event=[record.line for record in records]  # list[str]
```

This violates the type contract. `to_dict()` serializes it as-is (a JSON array when persisted), and `from_dict()` passes it through without validation. Any downstream consumer doing `isinstance(event.raw_event, str)` will silently miss Linux Audit events.

### 3.2 — `metadata` Population Gap (High)

Zeek is the only collector that leaves `metadata` as an empty dict `{}`. Every other collector populates at least `metadata["collector"]`. This means:
- Zeek events cannot be traced back to a specific collector instance.
- Any downstream code relying on `metadata["collector"]` will `KeyError` on Zeek events.

### 3.3 — `severity` Never Elevated (High)

No collector ever sets `severity` above `INFO`. Notable gaps:
- **Suricata alerts** carry severity in `attributes["severity"]` (an integer 1–3) but the canonical `severity` field stays `INFO`.
- **Windows 4625** (authentication failure) should be at least `LOW`.
- **Windows 1102** (audit log cleared) should be `HIGH` or `CRITICAL`.
- **Linux Audit `USER_CHAUTHTOK`** (credential change) should be `MEDIUM`+.

### 3.4 — `tags` Never Populated (Medium)

The `tags` tuple is always `()`. No collector classifies events with tags (e.g., `"network"`, `"host"`, `"auth"`, `"process"`), despite the field existing for exactly this purpose.

### 3.5 — `sensor` Field is Dead (Medium)

The `sensor` field exists on `NormalizedEvent` but **no collector populates it**. It is always `None`. Either remove it or define its semantics (e.g., sensor hostname, probe name).

### 3.6 — Attribute Key Namespace Collision Risk (High)

Zeek stores attributes **without a source prefix**:

```python
attributes={"uid", "service", "duration", "orig_bytes", "resp_bytes", "conn_state", "history", "orig_pkts", "resp_pkts"}
```

All other collectors prefix: `suricata_event_type`, `sysmon_event_id`, `windows_event_id`, `audit_record_type`. A future collector or cross-source correlation query that does `attributes["service"]` will collide with any other source that also uses bare keys.

### 3.7 — Source Record ID Inconsistency (Medium)

Each source has a different concept of "unique record ID" and stores it differently:

| Source | ID field | Location | Type |
|---|---|---|---|
| Zeek | `uid` | `attributes["uid"]` | `str` |
| Suricata | `flow_id` / `community_id` | `attributes["flow_id"]` / `attributes["community_id"]` | `int` / `str` |
| Sysmon | `EventRecordID` | `attributes["event_record_id"]` | `int` |
| Win EvtLog | `EventRecordID` | `attributes["event_record_id"]` | `int` |
| Linux Audit | audit serial | `metadata["audit_serial"]` **and** `attributes["audit_serial"]` | `str` |

There is no canonical `source_event_id` field. The `event_id` (UUID) is always auto-generated and **non-deterministic** — re-parsing the same log line produces a different UUID every time, breaking idempotent replay and deduplication.

### 3.8 — `source_type` Naming Inconsistency (Low)

`"windows_event_log"` uses underscores while `"zeek"`, `"suricata"`, `"sysmon"` are single words. `"linux_audit"` also uses an underscore. This is cosmetic but affects pattern matching and configuration keys.

### 3.9 — `event_type` Taxonomy Overlaps (Medium)

`"process_create"` is emitted by **both** Sysmon (EID 1) and Windows Event Log (EID 4688). `"dns_query"` is emitted by **both** Sysmon (EID 22) and Suricata. This is potentially good for cross-source correlation, but it is **unintentional** — there is no shared taxonomy table or documented contract guaranteeing these strings stay aligned.

### 3.10 — Missing-Value Sentinel Inconsistency (Medium)

Each collector has its own set of "missing" sentinels:

| Collector | IP sentinels | Port sentinels |
|---|---|---|
| Zeek | `"-"`, `""` | `0` → `None` |
| Suricata | `"-"`, `"none"`, `"null"` | non-int, out of range → `None` |
| Sysmon | `"-"`, `"::"`, `"0.0.0.0"` | `"-"`, `"0"` → `None` |
| Win EvtLog | `"-"`, `"::"`, `"0.0.0.0"` | `"-"`, `"0"` → `None` |
| Linux Audit | `"localhost"`, `"none"` | *(not extracted)* |

`"0.0.0.0"` is a valid IP address (passes `ip_address()` validation in `__post_init__`) but Sysmon and Win EvtLog filter it out, while the model itself would accept it.

### 3.11 — Host-Based Collectors Omit Network Fields (Low — by design)

Windows Event Log and Linux Audit never populate `dst_ip`, `dst_port`, `protocol`. Sysmon only populates them for Event ID 3 (network connection). This is expected for host-centric logs but means downstream network-correlation logic must null-check aggressively.

### 3.12 — `metadata` and `attributes` Mutability on Frozen Dataclass (Medium)

`NormalizedEvent` is `frozen=True`, but `metadata` and `attributes` are mutable `dict` objects. The docstring says "callers must treat the supplied mapping values as immutable after construction" — this is a convention, not enforced. `to_dict()` returns **direct references** to the same dicts (not copies), so any consumer that mutates the returned dict corrupts the original event.

### 3.13 — Downstream Type Mismatch: `FeatureExtractor` (High)

`FeatureExtractor.extract()` is typed to accept `ConnectionEvent`, but `ReplayReader.read_events()` yields `NormalizedEvent`. This works at runtime via duck typing (both have `src_ip`, `dst_port`, `timestamp`, etc.), but:
- `ConnectionEvent` uses field `proto`; `NormalizedEvent` uses `protocol`. The `aggregators._field()` helper handles this, but `FeatureExtractor.extract()` itself accesses `event.src_ip` directly — which works only because both types happen to have the same attribute name.
- `aggregate_by_src_ip()`, `aggregate_by_dst_port()`, `aggregate_by_dst_ip()` are typed `list[ConnectionEvent]` only and will fail type-checking with `NormalizedEvent`.

---

## 4. Serialization & Memory Implications

### 4.1 — Serialization (`to_dict` / `from_dict`)

| Field | `to_dict()` | `from_dict()` | Round-trip safe? |
|---|---|---|---|
| `event_id` | `str(self.event_id)` | `UUID(str(...))` | ✅ |
| `timestamp` | `.isoformat()` | `datetime.fromisoformat(...)` | ✅ |
| `severity` | `.value` (int) | `Severity(...)` | ✅ |
| `tags` | `list(self.tags)` | `tuple(...)` | ✅ |
| `raw_event` | **as-is (no copy)** | as-is | ⚠️ `list[str]` violates type |
| `metadata` | **as-is (no copy)** | as-is | ⚠️ shared reference |
| `attributes` | **as-is (no copy)** | as-is | ⚠️ shared reference |

**SQLite persistence** (`SQLiteAdapter.save`) calls `json.dumps(data, default=str, separators=(",", ":"))`. This handles `list[str]` raw_event fine (serialized as JSON array), but the **type contract** on the model says `str | dict | None`. A consumer that does `json.loads(raw_event)` expecting a `str` will break on Linux Audit events.

### 4.2 — Memory Footprint

| Component | Per-event cost | Concern |
|---|---|---|
| `raw_event` (str) | Full original line/XML — typically 200B–2KB | **Doubles** memory: data exists in both `raw_event` and parsed `attributes` |
| `raw_event` (list[str]) | Linux Audit: sum of all grouped lines | Can be large for `EXECVE` groups with many arguments |
| `attributes` | All parsed fields, including those already in canonical fields | **Redundant** — Sysmon stores `SourceIp` in both `src_ip` and `attributes["SourceIp"]` |
| `metadata` | Small (collector name, bookmark, serial) | Low concern |
| `event_id` (UUID) | 16 bytes (native) / 36 bytes (str) | Low concern |
| Frozen + `slots=True` | Eliminates `__dict__` overhead | ✅ Good |

**Key concern**: `raw_event` + `attributes` together can 2–3× the effective memory per event because `attributes` often duplicates data already extracted into canonical fields. For high-throughput sources (Suricata EVE JSON at 10k events/sec), this matters.

### 4.3 — Non-Deterministic `event_id`

`event_id = uuid4()` means the **same source event** parsed twice (e.g., replay vs. live) gets different UUIDs. This breaks:
- Idempotent replay (can't detect "already processed").
- Deduplication across re-ingest runs.
- Cross-pipeline event correlation by ID.

---

## 5. Proposed Field Classification

### 5.1 — Canonical Fields (source-neutral, queryable)

Fields that every collector **should** populate when the source data supports them, with consistent semantics:

| Field | Type | Required? | Notes |
|---|---|---|---|
| `source_type` | `str` | ✅ always | Standardized short names (see §6.1) |
| `event_type` | `str` | ✅ always | From shared taxonomy (see §6.2) |
| `timestamp` | `datetime` (UTC) | ✅ always | Source event time, not collection time |
| `hostname` | `str \| None` | when available | Endpoint or sensor hostname |
| `sensor` | `str \| None` | when available | Probe/sensor name (define semantics) |
| `src_ip` | `str \| None` | when available | Validated via `ip_address()` |
| `src_port` | `int \| None` | when available | 0–65535 |
| `dst_ip` | `str \| None` | when available | Validated via `ip_address()` |
| `dst_port` | `int \| None` | when available | 0–65535 |
| `protocol` | `str \| None` | when available | Lowercase (`"tcp"`, `"udp"`, `"icmp"`) |
| `username` | `str \| None` | when available | Normalized (domain stripped?) |
| `process_name` | `str \| None` | when available | Full path or basename (decide) |
| `command_line` | `str \| None` | when available | Full command line string |
| `severity` | `Severity` | ✅ always | Mapped from source severity (see §6.3) |

### 5.2 — Metadata Fields (platform processing context)

Fields about **how** the event was collected, not about the event itself:

| Field | Type | Required? | Notes |
|---|---|---|---|
| `event_id` | `UUID` | ✅ always | **Deterministic** from source record ID (see §6.4) |
| `schema_version` | `int` | ✅ always | Bump on breaking schema changes |
| `metadata.collector` | `str` | ✅ always | Collector instance name |
| `metadata.collected_at` | `datetime` | ✅ always | When the collector read the record |
| `metadata.source_record_id` | `str \| int` | when available | Native record ID from source |
| `metadata.bookmark` | `str \| int \| dict` | when available | Checkpoint for resumption |
| `metadata.channel` | `str` | Win EvtLog only | Windows event channel |
| `metadata.provider` | `str` | Win EvtLog only | Windows provider GUID/name |

### 5.3 — Source-Specific Attributes (in `attributes` dict)

Fields that are **unique to a source** and have no canonical equivalent. All keys **must** be namespaced with a source prefix:

| Source | Prefixed keys | Example |
|---|---|---|
| Zeek | `zeek_*` | `zeek_uid`, `zeek_service`, `zeek_duration`, `zeek_conn_state`, `zeek_history`, `zeek_orig_bytes`, `zeek_resp_bytes`, `zeek_orig_pkts`, `zeek_resp_pkts` |
| Suricata | `suricata_*` | `suricata_event_type`, `suricata_flow_id`, `suricata_community_id`, `suricata_alert`, `suricata_flow`, `suricata_dns`, `suricata_http`, `suricata_tls`, `suricata_ssh`, `suricata_fileinfo` |
| Sysmon | `sysmon_*` | `sysmon_event_id`, `sysmon_event_record_id`, `sysmon_image`, `sysmon_user`, `sysmon_command_line`, ... |
| Win EvtLog | `windows_*` | `windows_event_id`, `windows_event_record_id`, `windows_channel`, `windows_provider`, ... |
| Linux Audit | `audit_*` | `audit_record_type`, `audit_record_types`, `audit_serial`, `audit_execve_arguments`, `audit_key`, ... |

---

## 6. Proposed Phase 3 Schema Contract

### 6.1 — `source_type` Standardization

```
"zeek"          → "zeek"          (unchanged)
"suricata"      → "suricata"      (unchanged)
"sysmon"        → "sysmon"        (unchanged)
"windows_event_log" → "windows_event_log" (unchanged, but document)
"linux_audit"   → "linux_audit"   (unchanged)
```

**Rule**: `source_type` must be lowercase, use underscores for multi-word, and be documented in a central registry. No collector may invent a new value without registering it.

### 6.2 — `event_type` Shared Taxonomy

Define a central `EventType` enum/constant table (similar to `Severity`) that all collectors reference:

```python
class EventType:
    NETWORK_CONNECTION = "network_connection"
    DNS_QUERY = "dns_query"
    HTTP_TRANSACTION = "http_transaction"
    TLS_CONNECTION = "tls_connection"
    SSH_ACTIVITY = "ssh_activity"
    FILE_OBSERVATION = "file_observation"
    PROCESS_CREATE = "process_create"
    PROCESS_ACCESS = "process_access"
    REGISTRY_MODIFY = "registry_modify"
    AUTHENTICATION_SUCCESS = "authentication_success"
    AUTHENTICATION_FAILURE = "authentication_failure"
    ACCOUNT_CHANGE = "account_change"
    SERVICE_INSTALL = "service_install"
    AUDIT_LOG_CLEARED = "audit_log_cleared"
    IDS_ALERT = "ids_alert"
    # ...
```

**Rule**: `"connection"` (Zeek's current value) should become `"network_connection"` to align with Sysmon EID 3. `"dns_query"` is already shared — make it official.

### 6.3 — `severity` Mapping Contract

Each collector **must** map source severity to the canonical `Severity` enum:

| Source | Source field | Mapping |
|---|---|---|
| Suricata alert | `alert.severity` (1–3) | 1→HIGH, 2→MEDIUM, 3→LOW (Suricata uses inverted scale) |
| Win EvtLog 4625 | *(implicit)* | `LOW` |
| Win EvtLog 1102 | *(implicit)* | `CRITICAL` |
| Win EvtLog 4688 | *(implicit)* | `MEDIUM` |
| Linux Audit `USER_CHAUTHTOK` | *(implicit)* | `MEDIUM` |
| Linux Audit `USER_ROLE_CHANGE` | *(implicit)* | `HIGH` |
| All others | *(default)* | `INFO` |

### 6.4 — Deterministic `event_id` Contract

`event_id` should be **deterministic** — derived from the source's native record ID, not `uuid4()`:

```python
# Proposed: UUIDv5 (namespace + source_record_id)
import uuid
NAMESPACE = uuid.UUID("...fixed-namespace-uuid...")
event_id = uuid.uuid5(NAMESPACE, f"{source_type}:{source_record_id}")
```

| Source | `source_record_id` |
|---|---|
| Zeek | `uid` (e.g., `"C12345"`) |
| Suricata | `flow_id` (int) |
| Sysmon | `EventRecordID` (int) |
| Win EvtLog | `channel:EventRecordID` |
| Linux Audit | `audit_serial` |

This makes replay idempotent and enables cross-run deduplication.

### 6.5 — `raw_event` Type Contract

**Option A** (recommended): Expand the type to include `list`:
```python
raw_event: str | list[str] | dict[str, Any] | None = None
```

**Option B**: Normalize Linux Audit to a joined string:
```python
raw_event="\n".join(record.line for record in records)
```

Either way, `to_dict()` must **deep-copy** `raw_event`, `metadata`, and `attributes` to prevent shared-reference mutation:
```python
import copy
"raw_event": copy.deepcopy(self.raw_event),
"metadata": copy.deepcopy(self.metadata),
"attributes": copy.deepcopy(self.attributes),
```

### 6.6 — `metadata` Minimum Contract

Every collector **must** populate:
```python
metadata={
    "collector": self.name,           # collector instance name
    "collected_at": <datetime>,       # when the record was read
    "source_record_id": <str|int>,    # native source record ID
}
```

Zeek currently omits all of these — this is a **must-fix**.

### 6.7 — `attributes` Namespace Contract

All keys in `attributes` **must** be prefixed with the source type:
```python
# Zeek (currently unprefixed — must change)
attributes={"zeek_uid": uid, "zeek_service": service, ...}

# Suricata (already prefixed — keep)
attributes={"suricata_event_type": raw_event_type, ...}
```

**Exception**: Cross-source standard attributes that are promoted to canonical fields (e.g., `src_ip`) should **not** also be duplicated in `attributes`.

### 6.8 — `tags` Population Contract

Each collector should tag events with at minimum:
```python
tags=("network",)      # Zeek, Suricata (network sources)
tags=("host",)         # Sysmon, Win EvtLog, Linux Audit (host sources)
tags=("auth",)         # authentication events
tags=("process",)      # process creation events
```

### 6.9 — `sensor` Field Decision

**Option A**: Remove `sensor` from the schema (it's unused).
**Option B**: Define it as "the name of the probe/sensor that generated the telemetry" and require network collectors (Zeek, Suricata) to populate it from configuration.

### 6.10 — Downstream Consumer Contract

`FeatureExtractor` and `aggregate_by_*` functions must be retyped to accept `NormalizedEvent` (or a `Protocol` that both `ConnectionEvent` and `NormalizedEvent` satisfy). The `ConnectionEvent` legacy model should be deprecated or made a subclass/adapter of `NormalizedEvent`.

---

## 7. Summary of Required Changes

| # | Issue | Severity | Collectors affected |
|---|---|---|---|
| 1 | `raw_event` type violation (`list[str]`) | Critical | Linux Audit |
| 2 | `metadata` empty for Zeek | High | Zeek |
| 3 | `severity` never elevated | High | All |
| 4 | Non-deterministic `event_id` | High | All |
| 5 | Attribute keys unprefixed | High | Zeek |
| 6 | `to_dict()` returns shared references | High | Model |
| 7 | `tags` never populated | Medium | All |
| 8 | `sensor` field unused | Medium | All |
| 9 | Missing-value sentinel inconsistency | Medium | All |
| 10 | `event_type` taxonomy not centralized | Medium | All |
| 11 | `source_record_id` not canonical | Medium | All |
| 12 | Downstream type mismatch (`FeatureExtractor`) | Medium | Pipeline |
| 13 | `source_type` naming inconsistency | Low | Win EvtLog |
| 14 | Redundant data in `attributes` | Low | Sysmon, Win EvtLog |

---

*This audit was performed without modifying any files. The proposed Phase 3 schema contract addresses type safety, serialization correctness, memory efficiency, and cross-source correlation. The highest-priority fixes are the `raw_event` type violation, Zeek's empty `metadata`, the non-deterministic `event_id`, and the unprefixed Zeek attribute keys.*
