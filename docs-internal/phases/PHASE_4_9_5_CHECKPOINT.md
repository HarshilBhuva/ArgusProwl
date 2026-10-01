# Phase 4.9.5 Checkpoint

**Date:** 2026-09-02
**Sub-phase:** 4.9.5 — Ordered Temporal Sequence Detection Implementation
**Status:** COMPLETE

---

## Research Summary

Research validated the following semantics for ordered sequence detection:

- **Ordered Events**: Events must occur in strict chronological order as configured
- **Sequence Windows**: Configurable time window bounding the entire sequence
- **Grouping**: Events must belong to the same configured group (e.g., src_ip)
- **Overlapping Sequences**: Multiple sequences may progress independently per group
- **Missing/Out-of-Order Events**: Strict ordering - wrong step or order prevents completion
- **Bounded State**: LRU eviction for groups, bounded sequences per group

Reference patterns:
- Elastic EQL sequence semantics (ordered event sequences)
- Sigma correlation rules (sequential pattern detection)

---

## Implementation Summary

### Files Created

| File | Purpose |
|------|---------|
| `app/detection/detectors/ordered_sequence_state.py` | Bounded state for sequence tracking |
| `app/detection/detectors/ordered_sequence_correlation.py` | Sequence detector implementation |
| `tests/test_ordered_sequence_correlation.py` | Comprehensive tests |

### Files Modified

| File | Change |
|------|--------|
| `app/detection/detectors/__init__.py` | Added OrderedSequenceDetector export |
| `app/detection/rule_loader.py` | Added OrderedSequenceDetector registration and parsing |

---

## State Design

### OrderedSequenceState

Bounded state structure for tracking partial and complete sequences:

- **group_key**: Tuple identifying the group
- **sequences**: Deque of SequenceProgress objects (bounded per group)
- **total_steps**: Number of steps required for completion
- **window_duration**: Maximum time from sequence start to completion
- **triggered/trigger_event_id**: Completion tracking
- **completed_sequence**: Reference to completed sequence

### SequenceProgress

Tracks progress within a single sequence:

- **steps**: List of SequenceStep objects
- **started_at**: Sequence start timestamp
- **last_event_time**: Last event timestamp (for expiration)
- **get_contributing_event_ids()**: Returns ordered event IDs
- **get_sequence_timespan()**: Returns time span in seconds

### Bounds

| Limit | Default | Notes |
|-------|---------|-------|
| max_keys | 10000 | LRU eviction for groups |
| max_sequences_per_key | 100 | Bounded partial sequences |
| contributing_event_ids | 50 | Bounded event ID collection |
| step_types in evidence | 5 | Bounded step type reporting |

---

## Sequence Semantics

### Core Behavior

1. **Ordered Matching**: Events must match steps in strict order
2. **Per-Group Tracking**: Each group maintains independent sequences
3. **Step Advancement**: Event matching next expected step advances that sequence
4. **Completion Detection**: Final matching step triggers completion
5. **Re-arm**: Completed sequence clears triggered state for new sequences
6. **Expiration**: Sequences with events outside window are evicted (FIFO)

### State Transitions

```
Event arrives → Match existing sequence's next step → Advance or Start new
                                                         ↓
                                          Complete? → DetectionResult
                                                         ↓
                                          Not complete → Partial sequence
```

### Edge Cases

- **Multiple Matching Partial Sequences**: A single event can advance multiple in-progress sequences if it matches the next expected step for all of them.
- **Maximum Timespan**: Enforced a maximum allowed sequence duration (30 days) to prevent unbounded state.
- **Single-Step Consistency**: Enforced a minimum of 2 steps for ordered sequences at the detector level; removed single-step completion logic from state.
- **Sequence Re-arm**: Verified that completion of one sequence does not suppress subsequent valid sequences.
- **Overlapping Sequences**: Multiple sequences can progress independently; a single event can complete multiple sequences.

## Hardening Results

- **Multiple-sequence result**: Fixed to allow one event to advance multiple partial sequences.
- **Maximum-timespan result**: Added `MAX_ALLOWED_TIMESPAN` (30 days) and validation in `OrderedSequenceDetector`.
- **Single-step result**: Consistent requirement of >= 2 steps.
- **Re-arm result**: Verified via regression tests.
- **Tests**: 30 focused ordered-sequence tests passed.
- **Full-suite result**: 1,193 tests passed (the full-suite count).
- **Files changed**:
    - `app/detection/detectors/ordered_sequence_state.py`
    - `app/detection/detectors/ordered_sequence_correlation.py`

PHASE 4.9.5 HARDENING COMPLETE — READY FOR REVIEW

| Scenario | Behavior |
|----------|----------|
| Wrong order event | Ignored (doesn't match any step) |
| Event matching multiple sequences | All valid matching partial sequences may advance |
| Sequence expires mid-progress | Partial sequence evicted |
| Single-step sequence | Rejected; minimum 2 steps |
| Event matching no step | Ignored, no new sequence started |
| Timespan > 30 days | Rejected |

---

## DetectionResult Contract

For completed sequences:

- **event_id**: Final event completing the sequence
- **contributing_event_ids**: Ordered tuple of all sequence event IDs
- **evidence**: Structured info including step count, group fields, step types
- **metadata**: Timespan, step count, group_by fields
- **severity**: HIGH (consistent with other correlation detectors)
- **confidence**: Configurable (default 0.7)
- **No correlation/risk scoring** (consistent with existing detectors)

---

## RuleLoader Integration

### YAML Schema

```yaml
detector: OrderedSequenceDetector

parameters:
  correlation:
    type: sequence
    sequence:
      steps:
        - event_type: login
        - event_type: data_access
      group_by:
        - src_ip
      timespan: 5m
```

### Validation

| Check | Error |
|-------|-------|
| sequence.steps exists | DetectionError |
| At least 2 steps | DetectionError |
| Each step is a valid mapping | DetectionError |
| Step fields are valid filter fields | DetectionError |
| group_by fields are valid | DetectionError |
| timespan is valid format | DetectionError |

### Valid Filter Fields for Steps

```
event_type, source_type, src_ip, dst_ip, hostname, username, process_name
```

### Valid Group By Fields

```
src_ip, dst_ip, hostname, username, event_type
```

---

## Replay Integration

Uses standard `DetectionManager.process_event()` path:

1. ReplayEngine calls `detection_manager.process_event(event)`
2. DetectionManager calls `detector.observe(event)` then `detector.detect(event)`
3. OrderedSequenceDetector state is fresh per replay (normal registration)

### Verification

`test_semantic_replay_sequence` proves:
- Fresh state per replay
- Two independent sequences detected
- Correct contributing event IDs
- No state leakage between replays

---

## Tests

### Test Classes

| Class | Tests |
|-------|-------|
| TestOrderedSequenceState | 9 tests |
| TestOrderedSequenceDetector | 11 tests |
| TestOrderedSequenceRuleLoader | 7 tests |
| TestOrderedSequenceReplay | 1 test |
| **Total** | **28 tests** |

### Coverage

#### State Tests
- ✅ Basic sequence completion
- ✅ Wrong order no completion
- ✅ Three-step sequence
- ✅ Outside timespan expires
- ✅ Different groups isolated
- ✅ Triggered state cleared
- ✅ Contributing event IDs collected
- ✅ Timespan calculation

#### Detector Tests
- ✅ Basic sequence detection
- ✅ Three-step sequence
- ✅ Wrong order not detected
- ✅ Different groups isolated
- ✅ Multiple group fields
- ✅ Missing group field
- ✅ Timespan exceeded no completion
- ✅ Unmatched event doesn't start sequence
- ✅ Disabled detector returns no match
- ✅ Re-arm after completion
- ✅ Evidence contains sequence info
- ✅ Max keys limit

#### RuleLoader Tests
- ✅ Valid sequence rule parsing
- ✅ Invalid sequence (no steps)
- ✅ Invalid sequence (single step)
- ✅ Invalid timespan
- ✅ Invalid group_by
- ✅ Invalid step field

#### Replay Tests
- ✅ Semantic replay sequence

---

## Full Test Suite

```
============================= 1185 passed in 7.17s =============================
```

All existing tests pass. No regressions.

---

## Validation

```
.venv/bin/python -m compileall -q app tests main.py  ✓
git diff --check                                    ✓
.venv/bin/python main.py validate-config            ✓
.venv/bin/python main.py health                     ✓
.venv/bin/pytest -q                                 ✓ (1185 tests)
```

---

## Security/Bounds Review

### Resource Limits

| Resource | Limit | Enforcement |
|----------|-------|-------------|
| Group keys | 10,000 | LRU eviction |
| Sequences per group | 100 | Deque maxlen |
| Contributing event IDs | 50 | Limit on collection |
| Step types in evidence | 5 | Slice limit |

### Attack Scenarios

| Scenario | Result |
|----------|--------|
| Millions of unrelated events | Limited to 10,000 groups |
| Millions of unique groups | LRU eviction, oldest evicted |
| Sequences that never complete | Partial sequences expire via window |
| Very long requested timespan | Accepted as configured (bounded per-group) |
| Repeated partial sequences | Bounded per group, oldest evicted |

### Notes

- Implementation does not claim DoS-proof
- Bounded by design to prevent unbounded memory growth
- All state is in-memory, not persisted

---

## Audit Checklist

### OrderedSequenceState
* ✅ Timestamp tracking for each step
* ✅ Ordered sequence progress tracking
* ✅ Sequence completion detection
* ✅ Partial sequence advancement
* ✅ Expiration based on last_event_time
* ✅ Multiple sequences per group
* ✅ Bounded sequences per group
* ✅ Contributing event IDs (ordered)
* ✅ Timespan calculation
* ✅ Thread safety (via Lock)

### OrderedSequenceDetector
* ✅ Consumes NormalizedEvent
* ✅ observe() + detect() lifecycle
* ✅ Configurable steps, timespan, group_by
* ✅ Step condition matching
* ✅ Missing group field handled safely
* ✅ Sequence completion triggers
* ✅ Triggered state managed
* ✅ Re-arm after completion
* ✅ Bounded group count (LRU)
* ✅ Bounded sequences per group
* ✅ Thread safe

### RuleLoader
* ✅ Detector registration
* ✅ Sequence parameter parsing
* ✅ Validation for steps, group_by, timespan
* ✅ Valid step field validation
* ✅ Malformed configuration fails clearly

### Replay
* ✅ Fresh state per replay
* ✅ No state leakage
* ✅ Normal registration path
* ✅ Semantic equivalence verified

---

**PHASE 4.9.5 IMPLEMENTATION COMPLETE — READY FOR REVIEW**

## Related Documents

- [[PHASE_4_9_6_CHECKPOINT]]
- [[PHASE_4_9_4_CHECKPOINT]]
- [[PHASE_4_9_2_CHECKPOINT]]
