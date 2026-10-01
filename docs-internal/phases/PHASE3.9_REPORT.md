# Phase 3.9 — Cross-Collector Normalization Audit & Common Semantic Review

## 1. Baseline test count
397 tests passed.

## 2. Final test count
397 tests passed.

## 3. SourceType audit
All five collectors use exactly one canonical `SourceType` (e.g., `SourceType.ZEEK`, `SourceType.SYSMON`). No aliases or conflicting literals exist.

## 4. EventType audit
All emitted event types map to canonical `EventType` constants or intentional unknown types (e.g., `zeek_unknown`, `suricata_unknown`). No obsolete strings or accidental duplicates were found.

## 5. Timestamp audit
All collectors produce timezone-aware `datetime` objects normalized to UTC. The parsing logic is trivial (1-2 lines) and input formats differ (ISO 8601 vs epoch). A shared helper was not created to avoid unnecessary abstraction.

## 6. source_record_id audit
Native identity mechanisms differ significantly across sources (e.g., Zeek `uid`, Suricata `tx_id`, Sysmon `EventRecordID`, Linux Audit `audit_serial`). These are correctly preserved as strings.

## 7. Identity/username audit
Actor/target semantics differ across sources (e.g., Windows `SubjectUserName` vs `TargetUserName`). The `username` field correctly represents the primary textual account identity, with additional identities remaining in attributes.

## 8. Process audit
Process semantics differ (e.g., Sysmon `Image` vs Linux Audit `exe`). Canonical fields are populated appropriately, and source-specific details (e.g., `ProcessGuid`, `execve_arguments`) remain in attributes.

## 9. Network audit
Canonical network fields (`src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`) are populated correctly. However, the handling of "empty" or "invalid" values (e.g., `-`, `::`, `0.0.0.0`, `localhost`, `none`) differs across sources. A shared helper was not created to preserve these source-specific semantics.

## 10. Hostname audit
Hostname correctly represents the host that produced the telemetry. Destination/application names remain in attributes.

## 11. raw_event audit
Every collector preserves the most faithful safe representation of the raw event (string, dict, or list of strings).

## 12. metadata/attributes audit
The distinction between `metadata` (platform processing context) and `attributes` (source-specific telemetry) is correctly maintained across all collectors.

## 13. tags audit
Tags are currently empty `()` for all collectors. Tag generation is deferred to a later semantic layer.

## 14. unknown-event audit
Unknown events are preserved with their original source type and source-specific event identifier (e.g., `sysmon_unknown`).

## 15. alert-vs-telemetry audit
Suricata alerts correctly map to `EventType.IDS_ALERT` and instantiate `NormalizedEvent`. They remain telemetry and do not bypass the Detection Engine.

## 16. ConnectionEvent findings
`ConnectionEvent` is still an active runtime dependency for the feature engineering module (`app/feature_engineering/`). Its removal is marked as a future explicit task.

## 17. Shared helper candidates
- Timestamp parsing
- Network parsing
- Username handling
- Source identity
- UID resolution
- Tag generation

## 18. SHARE / KEEP SOURCE-SPECIFIC / DEFER decisions

| Candidate | Decision | Reason |
|---|---|---|
| Timestamp parsing | KEEP SOURCE-SPECIFIC | Semantics are identical (UTC), but input formats differ (ISO vs epoch) and implementations are trivial. |
| Network parsing | KEEP SOURCE-SPECIFIC | Source semantics differ for "empty" values (e.g., `-`, `::`, `0.0.0.0`, `localhost`, `none`). |
| Username handling | KEEP SOURCE-SPECIFIC | Actor/target semantics differ across sources. |
| Source identity | KEEP SOURCE-SPECIFIC | Native identity mechanisms differ significantly. |
| UID resolution | DEFER | Requires identity enrichment. |
| Tag generation | DEFER | Belongs to a later semantic layer. |

## 19. Production files modified
- `docs/Architecture.md`

## 20. Tests modified/added
None.

## 21. Documentation changes
Added "Phase 3.9 — Cross-Collector Normalization Review" section to `docs/Architecture.md`.

## 22. Performance assessment
No performance overhead was introduced, as no shared helpers or unnecessary abstractions were created. Existing O(k) parser behavior remains O(k).

## 23. Security assessment
No unsafe parsing mechanisms (e.g., `eval()`, `exec()`) were introduced. Raw telemetry is not logged unnecessarily.

## 24. Remaining technical debt
- `ConnectionEvent` must be migrated to `NormalizedEvent` in the feature engineering module.
- Tag generation and UID resolution are deferred.

No shared normalization helper was introduced because the audited semantics are not sufficiently identical.

PHASE 3.9 STATUS: READY FOR ACCEPTANCE

## Related Documents

- [[Architecture]]
