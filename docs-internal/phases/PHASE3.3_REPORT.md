# Phase 3.3 — Downstream Normalization Compatibility Report

## 1. Files Added
- None.

## 2. Files Modified
- `app/feature_engineering/sliding_window.py`: Updated to accept `NormalizedEvent` alongside `ConnectionEvent` using a union type `WindowEvent`.
- `app/feature_engineering/feature_extractor.py`: Updated `extract()` and `extract_batch()` to accept `NormalizedEvent`.
- `app/feature_engineering/aggregators.py`: Updated type hints for aggregation functions to use `ConnectionLike` (union of `ConnectionEvent` and `NormalizedEvent`).
- `app/models/connection_event.py`: Added a deprecation warning to the `ConnectionEvent` docstring.
- `tests/test_feature_engineering.py`: Added tests verifying `NormalizedEvent` compatibility in feature extraction, batch processing, and windowing.

## 3. Files Removed
- None.

## 4. FeatureExtractor Contract Before/After
- **Before**: `extract(event: ConnectionEvent) -> FeatureVector | None`
- **After**: `extract(event: ConnectionEvent | NormalizedEvent) -> FeatureVector | None`

## 5. ConnectionEvent Decision
- `ConnectionEvent` is retained as a deprecated compatibility model. It is still used by `ZeekConnLogParser` (which was not migrated in this phase) and existing tests. It is marked as deprecated in its docstring.

## 6. Compatibility Shim/Deprecation Decision
- No new shims were added. The existing `ConnectionLike` union type and `_field()` helper in `aggregators.py` were leveraged to provide a clean, type-safe compatibility path.

## 7. Shared Helpers Added
- None. Existing `_field()` helper in `aggregators.py` was sufficient.

## 8. Detection Behavior Comparison
- No detection behavior changes. The pipeline now consumes `NormalizedEvent` natively, producing identical feature vectors and detection results as before.

## 9. Replay Validation
- Replay pipeline verified to work with `NormalizedEvent` natively. No changes were required to `ReplayEngine` or `ReplayReader` as they were already yielding `NormalizedEvent` instances.

## 10. Tests Before/After
- **Before**: 376 tests passed.
- **After**: 379 passed (3 new tests added).

## 11. Full Validation Results
- `python -m compileall -q app tests main.py`: Passed.
- `pytest -q`: Passed (379 passed in 1.94s).
- `python main.py validate-config`: Passed.
- `python main.py health`: Passed.
- Collector behavior unchanged.
- Detection behavior unchanged.
- Replay CLI unchanged.

## 12. Performance Considerations
- No performance impact. The changes are purely type-hinting and minor logic updates to support the union type. Direct field access (`event.src_ip`) is preserved, maintaining O(1) access.

## 13. Remaining Technical Debt
- `ConnectionEvent` remains as a deprecated model.
- `ZeekConnLogParser` still produces `ConnectionEvent` (or rather, it produces `NormalizedEvent` but the parser itself is still tied to the old model in its return type hint).
- Full migration of all collectors to the new `SourceType` and `EventType` registries is still pending.

## 14. Confirmation of Collector Behavior
- Collector behavior is confirmed unchanged. All collectors continue to emit `NormalizedEvent` as they did before, and the downstream pipeline now handles them natively.
