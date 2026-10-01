PHASE 3.4 — ZEEK NORMALIZATION MIGRATION
========================================

Summary
-------
This document records the results of the Phase 3.4 Zeek normalization migration: the Zeek conn.log parser was migrated to emit the canonical `NormalizedEvent` fields per the Phase 3 contract while preserving Zeek-specific telemetry in `attributes` and retaining `raw_event` for replay/debug.

1) Files added
- None

2) Files modified
- `app/collectors/zeek/parser.py` — Migrate parser to use `SourceType.ZEEK` and `EventType.NETWORK_CONNECTION`; populate `source_record_id` from Zeek `uid`.
- `tests/test_zeek_conn_log_parser.py` — Updated expected event_type and added `source_record_id` assertion.
- `tests/test_normalized_event.py` — Updated expected canonical event_type.
- `tests/test_feature_engineering.py` — Updated sample fixtures to canonical event_type.
- `tests/collectors/zeek/test_zeek_collector.py` — Updated test subscription to canonical event_type.

3) Files removed
- None

4) Canonical field mappings
- `ts` → `timestamp` (float seconds → timezone-aware UTC datetime; fractional seconds preserved)
- `id.orig_h` → `src_ip`
- `id.orig_p` → `src_port`
- `id.resp_h` → `dst_ip`
- `id.resp_p` → `dst_port`
- `proto` → `protocol`

5) Event type changes
- Semantic change: old Zeek event type literal `"connection"` is migrated to canonical `EventType.NETWORK_CONNECTION` (serialized value: `"network_connection"`).

6) Source record ID implementation
- `source_record_id` is populated from Zeek `uid` when present and not `"-"` (e.g., `C123456789` → `source_record_id = "C123456789"`).
- No deterministic event_id generation or hashing was added — event identity semantics remain unchanged.

7) Attribute handling decision
- Zeek-specific fields (e.g., `uid`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `history`, `orig_pkts`, `resp_pkts`) are preserved in `attributes`.
- Canonical fields are not duplicated into `attributes`.

8) Any duplicated fields retained and why
- `attributes["uid"]` is retained alongside `source_record_id` for backward compatibility and replay/test consumers. This duplication is documented as technical debt to be reviewed later.

9) Legacy `ConnectionEvent` dependencies discovered
- `ConnectionEvent` remains in the codebase and is referenced by tests/fixtures. No deletion was performed in this phase.
- No active runtime dependency required deleting `ConnectionEvent` during this migration.

10) EventBus/detection references updated
- Tests that subscribed to the literal event string were updated to `"network_connection"` where relevant (test code only). Detection logic was not changed.
- Recommend reviewing any external rules or consumers that subscribe to the old literal `"connection"` and updating them when ready.

11) Replay validation
- The collector, replay reader, and replay tests were validated. Collector output remains replay-compatible. Replay runs produce events with `event_type == "network_connection"` and `source_record_id` preserved.

12) Tests before/after
- Before: 379 tests passing (baseline)
- After: 379 tests passing (full test suite run completed successfully)

13) Full validation results
- Static compile: `python -m compileall -q app tests main.py` executed.
- Test suite: `pytest -q` executed; full suite passed: `379 passed`.

14) Performance implications
- No substantial performance impact introduced: parser remains a single-pass TSV parser. No additional expensive serialization/deserialization was added. Complexity remains O(k) for parsing a line of size k.

15) Security considerations
- No use of `eval`/`exec` or dynamic imports introduced.
- Raw Zeek line preserved as a string in `raw_event` (not converted to arbitrary objects), maintaining safe replay/inspection semantics.

16) Remaining technical debt
- Consider de-duplicating `attributes["uid"]` vs `source_record_id` after downstream consumers and replay compatibility are confirmed.
- Document and update any external rules or configurations that still reference the literal `"connection"` event type.

Confirmation
------------
This migration normalizes the Zeek conn.log semantics (event type and canonical fields) without attempting to flatten all Zeek-specific telemetry into the universal `NormalizedEvent` schema. Canonical fields live in `NormalizedEvent` while Zeek-specific telemetry remains in `attributes`; `raw_event` is preserved for replay/debugging.

Reference: modified parser implementation — [app/collectors/zeek/parser.py](app/collectors/zeek/parser.py#L1-L200)

## Related Documents

- [[parser.py]]
