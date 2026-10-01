# Phase 4.9.6 Checkpoint

**Date:** 2026-09-03
**Sub-phase:** 4.9.6 — Cross-Detector Correlation: Minimal Primitive Implementation + Semantic Audit
**Status:** COMPLETE

---

## Semantic Audit Summary (2026-09-03)

The Phase 4.9.6 semantic audit verified the documented contracts for `CrossDetectorCorrelator`:

### Correlation-Instance Semantics (TODO 1)
- ✅ Implementation supports independent overlapping correlation instances
- ✅ "First valid sequence" semantics: when a completion step arrives, the correlator uses the EARLIEST valid sequence that can form
- ✅ Example: For sequence [A, B] with entries [A1, A2, B1]:
  - B1 completes with A1→B1 (earliest A before B1)
  - After A1 consumed, next B would complete with A2→B
- ✅ Re-arm mechanism: completed sequence entries are removed after emitting correlation
- ✅ Non-contiguous matching: A and B don't need to be adjacent in entries

### group_by Semantics (TODO 2)
- ✅ group_by fields are read from `NormalizedEvent` (the event parameter to `process()`)
- ✅ DetectionResult itself does NOT contain grouping fields
- ✅ Missing fields normalize to empty string `""` (deterministic)
- ✅ Different entities (different group values) are isolated into separate groups
- ✅ Valid group_by fields: `src_ip`, `dst_ip`, `hostname`, `username`

### Generated-Result Identity (TODO 3)
- ✅ rule_id is the correlator's configured name (not a source rule_id)
- ✅ result_id is a fresh UUID (distinct from all contributing result_ids)
- ✅ event_id is the current event's event_id
- ✅ contributing_event_ids preserves causal order (chronological)
- ✅ contributing_event_ids bounded by sequence length (not unbounded)
- ✅ Generated result's rule_id cannot satisfy source sequence rules

### Confidence Contract
- ✅ Confidence is the configured static value (default 0.8)
- ✅ Source DetectionResult confidence values are NOT aggregated

### Timespan and Bounds
- ✅ Maximum timespan: 30 days (`MAX_ALLOWED_TIMESPAN`)
- ✅ Timespan > 30 days raises `ValueError`
- ✅ State bounded by `max_entries` with LRU eviction

---

## Original Implementation Summary

### Pipeline Analysis
```
NormalizedEvent
  → DetectionManager.process_event()
    → Event-based detectors (observe + detect)
    → CrossDetectorCorrelator.process() [NEW]
  → DetectionResult list
  → DecisionEngine.process_detection_result()
  → Alert
  → IncidentService
```

**Key Finding**: Cross-detector correlation can be introduced with minimal architectural change by adding a `CrossDetectorCorrelator` that processes `DetectionResult` objects after individual detectors run, without modifying the `DetectionResult` schema or existing detector semantics.

---

## Design Decisions

### Chosen Primitive: CrossDetectorCorrelator

**What it does**:
- Maintains bounded in-memory state of recent DetectionResults grouped by configurable fields
- When a configured sequence of rule_ids completes within the timespan, produces a new DetectionResult
- Does NOT modify existing DetectionResult schema
- Does NOT modify existing detector semantics
- Preserves detector confidence separately from correlation

**Configuration**:
```yaml
rule_id: cross_correlation_1
detector: CrossDetectorCorrelator
parameters:
  correlation:
    type: cross_detector
    sequence: ["rule_a", "rule_b"]  # Rule IDs to correlate
    timespan: "5m"                  # Maximum time window
    group_by: ["src_ip"]            # Grouping fields
```

### State Ownership

**Decision**: State belongs to `CrossDetectorCorrelator` instance, registered with `DetectionManager`.

**Why**:
- Keeps correlation logic encapsulated
- Allows multiple correlators with different configurations
- Thread-safe with Lock
- Bounded state prevents memory leaks

### Constraints

| Constraint | Implementation |
|------------|----------------|
| Bounded state | `max_entries=10000` with LRU eviction |
| Maximum timespan | `timedelta(days=30)` enforced |
| Grouping | Configurable fields: `src_ip`, `dst_ip`, `hostname`, `username` |
| Duplicate handling | First valid sequence wins, re-arm on next completion |
| Replay parity | Deterministic state, no live application state dependency |

---

## Test Results

### Original Tests: 38 passed
- `test_basic_correlation` - Basic A → B correlation
- `test_wrong_order_no_correlation` - Wrong order handling
- `test_outside_timespan_no_correlation` - Timespan enforcement
- `test_different_groups_no_correlation` - Group isolation
- `test_duplicate_detections` - Duplicate handling
- `test_rearm` - Re-arm behavior
- `test_bounded_state` - State bounds
- `test_missing_grouping_fields` - Missing fields handling
- `test_three_rule_sequence` - 3+ rule sequences
- `test_disabled_correlator` - Enable/disable
- `test_parse_timespan` - Timespan parsing
- `test_invalid_timespan` - Invalid timespan error
- `test_invalid_sequence_length` - Sequence validation
- `test_evidence_structure` - Evidence format
- `test_metadata_structure` - Metadata format
- `test_confidence_preserved` - Confidence preservation
- `test_severity_is_high` - Severity assignment
- `test_contributing_event_ids` - Event ID tracking
- `test_detection_count` - Detection counting
- `test_state_keys` - State key counting
- `test_state_entries` - State entry counting
- `test_multiple_groups` - Multiple group tracking
- `test_expiration` - Entry expiration
- `test_no_matching_result` - Non-matching results
- `test_empty_results` - Empty results handling
- `test_all_unmatched_results` - Unmatched results
- `test_different_event_types` - Different event types
- `test_hostname_grouping` - Hostname grouping
- `test_username_grouping` - Username grouping
- `test_dst_ip_grouping` - Destination IP grouping
- `test_multiple_correlations_same_group` - Multiple correlations
- `test_concurrent_processing` - Thread safety
- `test_large_sequence` - Large sequences
- `test_description_format` - Description format
- `test_explanation_format` - Explanation format

### Semantic Audit Tests: 17 passed
- `test_two_overlapping_correlations_emit_two_results` - Independent instances
- `test_overlapping_sequences_emit_independent_results` - A1→A2→B1→B2 behavior
- `test_overlapping_partial_sequences_emit_one_result_per_completion` - Bounded state
- `test_group_key_built_from_normalized_event` - group_by source
- `test_missing_grouping_fields_normalize_to_empty_string` - Missing field handling
- `test_different_entities_isolated` - Group isolation
- `test_multi_field_group_by` - Composite group keys
- `test_generated_rule_id_is_correlator_name` - rule_id identity
- `test_generated_result_id_distinct_from_contributors` - result_id uniqueness
- `test_contributing_event_ids_causally_ordered` - Ordered IDs
- `test_contributing_event_ids_bounded_by_sequence_length` - Bounded IDs
- `test_generated_result_cannot_satisfy_source_rule_id` - Self-collision prevention
- `test_default_confidence_is_static` - Static confidence
- `test_configured_confidence_is_used_unchanged` - Unchanged confidence
- `test_max_allowed_timespan_is_30_days` - Max timespan
- `test_timespan_above_30_days_rejected` - Timespan validation
- `test_state_bounded_by_max_entries` - State bounds

### Full Test Suite: 1273 passed (100%)

---

## Architecture Preservation

### What Was NOT Changed
- ✅ `DetectionResult` schema unchanged
- ✅ Existing detector semantics preserved
- ✅ `DecisionEngine` unchanged
- ✅ `IncidentService` unchanged
- ✅ `Alert` schema unchanged
- ✅ Replay pipeline unchanged
- ✅ No arbitrary risk/confidence scoring
- ✅ No universal risk score introduced

### What Was Added
- ✅ `CrossDetectorCorrelator` class (new module)
- ✅ `register_correlator()` method on `DetectionManager`
- ✅ Cross-detector correlation processing in `process_event()`
- ✅ YAML rule parsing for `CrossDetectorCorrelator`
- ✅ 55 focused tests (38 original + 17 semantic audit)

---

## Validation Results

| Check | Status |
|-------|--------|
| `pytest -q` | ✅ 1273 passed |
| `compileall` | ✅ No errors |
| `git diff --check` | ✅ No whitespace errors |
| `validate-config` | ✅ Configuration valid |
| `health` | ✅ System healthy |

---

## Architectural Risks

### Remaining Risks
1. **State growth under high load**: Mitigated by `max_entries` limit with LRU eviction
2. **Correlation false positives**: Mitigated by configurable timespan and grouping
3. **Replay determinism**: Verified - state is deterministic and replay-safe

### No Critical Risks Identified

---

## Next Steps

Phase 4.9.6 is complete. The minimal cross-detector correlation primitive is implemented, validated, and semantically audited.

**STOP. Do not start Phase 4.9.7.**

---

**PHASE 4.9.6 FINAL SEMANTIC AUDIT COMPLETE — READY FOR REVIEW**

## Related Documents

- [[Architecture]]
- [[PHASE_4_9_4_CHECKPOINT]]
- [[PHASE_4_9_2_CHECKPOINT]]
- [[PHASE_4_9_5_CHECKPOINT]]
