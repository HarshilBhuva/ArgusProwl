# Phase 3.2 — Normalized Event Canonical Model Hardening Report

## 1. Files Added
- None.

## 2. Files Modified
- `app/models/normalized_event.py`: Updated the `NormalizedEvent` dataclass to include `source_record_id`, widened `raw_event` type, added validation, and ensured serialization safety.
- `tests/test_normalized_event.py`: Added tests for `source_record_id`, `raw_event` types, serialization isolation, and backward compatibility.

## 3. Files Removed
- None.

## 4. Exact NormalizedEvent Changes
- Added `source_record_id: str | None = None` to the `NormalizedEvent` dataclass.
- Updated `raw_event` type from `str | dict[str, Any] | None` to `str | list[str] | dict[str, Any] | None`.
- Added validation in `__post_init__` to ensure `source_record_id` is a string if provided.
- Updated `to_dict()` to include `source_record_id` and safely copy `metadata`, `attributes`, and `raw_event`.
- Updated `from_dict()` to handle `source_record_id`, defaulting to `None` if missing.

## 5. Serialization-Safety Implementation
- Used `copy.deepcopy()` in `to_dict()` for `raw_event`, `metadata`, and `attributes`. This ensures that mutating the serialized dictionary does not mutate the original event's nested structures.
- `tags` is converted to a list using `list(self.tags)`, which creates a new list, ensuring safety.

## 6. Performance Considerations
- `copy.deepcopy()` is used for `raw_event`, `metadata`, and `attributes` to guarantee complete isolation of nested mutable structures. While `deepcopy` has a performance cost, it is necessary to fulfill the strict requirement that mutating nested structures in the serialized output must not affect the original event. If profiling later shows this to be a bottleneck, a custom recursive copy or shallow copy (if nested structures are banned) could be implemented.
- The dataclass remains `frozen=True` and `slots=True` to minimize memory overhead and prevent accidental mutation of the envelope itself.

## 7. Schema-Version Decision
- `schema_version` remains at `1`. The addition of `source_record_id` with a default of `None` and the widening of `raw_event` are backward-compatible extensions. Existing persisted events without `source_record_id` will deserialize correctly, and existing consumers of `raw_event` will not break unless they strictly expect a string and encounter a list (which was already a potential issue with Linux Audit, now formalized).

## 8. Backward Compatibility Considerations
- `from_dict()` explicitly checks for the presence of `source_record_id` and defaults it to `None` if missing, ensuring that older persisted events can still be loaded without errors.
- No existing collectors were modified, so they will continue to function exactly as before, leaving `source_record_id` as `None`.

## 9. Tests Added
- `test_normalized_event_source_record_id`: Tests default value, string acceptance, non-string rejection, and round-trip serialization.
- `test_normalized_event_raw_event_types`: Tests acceptance of string, dict, list of strings, and None for `raw_event`.
- `test_normalized_event_serialization_isolation`: Tests that mutating nested structures in the serialized dictionary does not affect the original event.
- `test_normalized_event_backward_compatibility`: Tests deserialization of an old event dictionary without `source_record_id`.

## 10. Test Count Before/After
- **Before**: 372 tests passed.
- **After**: 376 tests passed (4 new tests added).

## 11. Validation Results
- `python -m compileall -q app tests main.py`: Passed with no syntax errors.
- `pytest -q`: Passed (376 passed in 1.49s).
- `python main.py validate-config`: Passed (Configuration valid).
- `python main.py health`: Passed (Overall Status: HEALTHY).
- No collector, detection, or replay behavior was changed.

## 12. Unexpected Compatibility Issues
- None encountered. The changes were strictly additive and backward-compatible.

## 13. Remaining Technical Debt
- Collectors still need to be migrated to populate `source_record_id` and use the new `SourceType` and `EventType` registries.
- `FeatureExtractor.extract()` still relies on duck typing to accept `NormalizedEvent` instead of `ConnectionEvent`.
- Deterministic `event_id` generation is deferred to a later phase.
- Attribute namespacing and automatic tag generation are deferred to later phases.