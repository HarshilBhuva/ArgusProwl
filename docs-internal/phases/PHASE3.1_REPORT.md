# Phase 3.1 — Normalization Contract & Registries Report

## 1. Files Added
- `app/constants/source_type.py`: Centralized registry for canonical source types.
- `app/constants/event_type.py`: Centralized taxonomy registry for semantic event types.
- `tests/test_normalization_contract.py`: Focused tests verifying the registries and contract rules.

## 2. Files Modified
- `app/constants/__init__.py`: Exported `SourceType` and `EventType`.
- `docs/Architecture.md`: Added the "Normalization Contract (Phase 3.1)" section detailing the semantics of `source_type`, `event_type`, severity, metadata, attributes, tags, canonical field promotion, event identity, and unknown events.

## 3. Files Removed
- None.

## 4. Exact Registries/Contracts Introduced
- **`SourceType` Registry**: Defines `ZEEK`, `SURICATA`, `SYSMON`, `WINDOWS_EVENT_LOG`, and `LINUX_AUDIT`.
- **`EventType` Taxonomy**: Defines 20 semantic event types across Network, File, Process, Authentication/Identity, System, and Security Telemetry categories (e.g., `NETWORK_CONNECTION`, `PROCESS_CREATE`, `AUTHENTICATION_SUCCESS`).
- **Normalization Contract**:
  - `source_type`: Who produced the telemetry.
  - `event_type`: What kind of security-relevant observation it is.
  - `severity`: Normalized severity of the source telemetry, not the final detection severity.
  - `metadata`: Platform processing context (e.g., collector identity, collection timestamp).
  - `attributes`: Source-specific information, namespaced to avoid collisions (e.g., `zeek_uid`).
  - `tags`: Multi-valued classification labels (e.g., `network`, `authentication`).
  - `event_id` vs `source_record_id`: Threat Hunter's identity vs native source identifier.
  - **Unknown Events**: Explicitly supported (e.g., `suricata_unknown`).

## 5. Existing Conflicts Discovered
- **`event_type` Overlaps**: Sysmon and Windows Event Log both emit `"process_create"`. Sysmon and Suricata both emit `"dns_query"`. This is desirable for cross-source correlation but was previously undocumented. The new `EventType` registry formalizes this.
- **`source_type` Naming**: `windows_event_log` and `linux_audit` use underscores, while others are single words. This was preserved in the `SourceType` registry to avoid breaking existing collectors.
- **`raw_event` Type Violation**: Linux Audit assigns a `list[str]` to `raw_event`, violating the `str | dict | None` contract. This was documented in the Phase 3 schema audit and remains untouched in this phase.

## 6. Tests Added
- `test_source_type_registry_contains_all_current_sources`
- `test_source_type_validation`
- `test_event_type_registry_contains_approved_types`
- `test_event_type_validation`
- `test_registries_are_independent`
- `test_no_accidental_duplicates_in_event_types`

## 7. Full Test Count Before/After
- **Before**: 366 tests passed.
- **After**: 372 tests passed (6 new contract tests added).

## 8. Validation Results
- `python -m compileall -q app tests main.py`: Passed with no syntax errors.
- `pytest -q`: Passed (372 passed in 2.25s).
- `python main.py validate-config`: Passed (Configuration valid).
- `python main.py health`: Passed (Overall Status: HEALTHY).
- No collector, detection, or replay behavior was changed.

## 9. Decisions Deferred to Phase 3.2
- Migrating existing collectors to use the new `SourceType` and `EventType` registries.
- Implementing deterministic `event_id` (e.g., UUIDv5 based on `source_record_id`).
- Automatically populating `tags`.
- Renaming existing attributes to include source-specific namespaces (e.g., `uid` -> `zeek_uid`).
- Fixing the `raw_event` type violation in the Linux Audit collector.

## 10. Technical Debt Discovered
- The `NormalizedEvent` dataclass is `frozen=True`, but `metadata` and `attributes` are mutable dictionaries. `to_dict()` returns direct references, meaning downstream consumers could accidentally mutate the original event.
- `FeatureExtractor.extract()` is typed to accept `ConnectionEvent` but receives `NormalizedEvent` during replay, relying on duck typing. This should be formalized with a Protocol or by deprecating `ConnectionEvent`.

## Related Documents

- [[Architecture]]
