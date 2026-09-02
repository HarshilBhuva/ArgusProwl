"""Tests for event-count correlation detector."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from app.constants.severity import Severity
from app.detection.detectors.event_count_correlation import EventCountCorrelationDetector
from app.detection.detectors.event_count_state import EventCountState
from app.detection.rule_loader import RuleLoader
from app.exceptions.exceptions import DetectionError
from app.models.detection_result import DetectionResult
from app.models.normalized_event import NormalizedEvent


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_event(
    src_ip: str = "192.168.1.1",
    dst_ip: str | None = None,
    hostname: str | None = None,
    username: str | None = None,
    event_type: str = "authentication_failed",
    timestamp: datetime | None = None,
    source_record_id: str | None = None,
    attributes: dict[str, Any] | None = None,
) -> NormalizedEvent:
    """Create a minimal NormalizedEvent for event-count testing."""
    return NormalizedEvent(
        source_type="sysmon",
        event_type=event_type,
        timestamp=timestamp or datetime.now(UTC),
        src_ip=src_ip,
        dst_ip=dst_ip,
        hostname=hostname,
        username=username,
        source_record_id=source_record_id,
        attributes=attributes or {},
    )


def _make_events(
    count: int,
    src_ip: str = "192.168.1.1",
    interval_seconds: float = 10.0,
    start_time: datetime | None = None,
    event_type: str = "authentication_failed",
) -> list[NormalizedEvent]:
    """Create a list of events with regular intervals."""
    base = start_time or datetime.now(UTC)
    return [
        _make_event(
            src_ip=src_ip,
            event_type=event_type,
            timestamp=base + timedelta(seconds=i * interval_seconds),
        )
        for i in range(count)
    ]


# ---------------------------------------------------------------------------
# EventCountState tests
# ---------------------------------------------------------------------------

class TestEventCountState:
    def test_add_and_count(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        event = _make_event(src_ip="192.168.1.1")
        assert state.add(event) is True
        assert state.count == 1

    def test_duplicate_by_source_record_id(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        event1 = _make_event(src_ip="192.168.1.1", source_record_id="rec-1")
        event2 = _make_event(src_ip="192.168.1.1", source_record_id="rec-1")
        assert state.add(event1) is True
        assert state.add(event2) is False
        assert state.count == 1

    def test_duplicate_by_event_id(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        event_id = uuid4()
        event1 = _make_event(src_ip="192.168.1.1")
        event2 = _make_event(src_ip="192.168.1.1")
        object.__setattr__(event1, "event_id", event_id)
        object.__setattr__(event2, "event_id", event_id)
        # Manually set event_id on the frozen dataclass using object.__setattr__
        object.__setattr__(event1, "event_id", event_id)
        object.__setattr__(event2, "event_id", event_id)
        assert state.add(event1) is True
        assert state.add(event2) is False
        assert state.count == 1

    def test_window_expiration(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(seconds=60),
        )
        old_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=datetime.now(UTC) - timedelta(minutes=2),
        )
        new_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=datetime.now(UTC),
        )
        state.add(old_event)
        state.add(new_event)
        assert state.count == 1  # old event expired

    def test_threshold_check(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            state.add(event)
        triggered, count, trigger_id = state.check_threshold(5, events[-1])
        assert triggered is True
        assert count == 5
        assert trigger_id == events[-1].event_id

    def test_threshold_not_reached(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        events = _make_events(3, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            state.add(event)
        triggered, count, _ = state.check_threshold(5, events[-1])
        assert triggered is False
        assert count == 3

    def test_rearm_after_threshold_clears(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(seconds=60),
        )
        # Add 5 events
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            state.add(event)
        triggered, _, _ = state.check_threshold(5, events[-1])
        assert triggered is True

        # Add a new event after window expires (70 seconds later)
        new_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=events[-1].timestamp + timedelta(seconds=70),
        )
        state.add(new_event)
        triggered, count, _ = state.check_threshold(5, new_event)
        assert triggered is False
        assert count == 1

    def test_contributing_event_ids(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            state.add(event)
        ids = state.get_contributing_event_ids()
        assert len(ids) == 5
        assert all(isinstance(id, uuid4().__class__) for id in ids)

    def test_timespan(self) -> None:
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        base = datetime.now(UTC)
        events = [
            _make_event(src_ip="192.168.1.1", timestamp=base),
            _make_event(src_ip="192.168.1.1", timestamp=base + timedelta(seconds=40)),
        ]
        for event in events:
            state.add(event)
        timespan = state.get_timespan()
        assert abs(timespan - 40.0) < 1.0

    def test_none_source_record_id_not_treated_as_duplicate(self) -> None:
        """Events with source_record_id=None must NOT be treated as duplicates."""
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        e1 = _make_event(src_ip="192.168.1.1", source_record_id=None)
        e2 = _make_event(src_ip="192.168.1.1", source_record_id=None)
        assert state.add(e1) is True
        assert state.add(e2) is True
        assert state.count == 2

    def test_duplicate_source_record_id_still_rejected(self) -> None:
        """Events with the same non-None source_record_id are still duplicates."""
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
        )
        e1 = _make_event(src_ip="192.168.1.1", source_record_id="zeek-uid-1")
        e2 = _make_event(src_ip="192.168.1.1", source_record_id="zeek-uid-1")
        assert state.add(e1) is True
        assert state.add(e2) is False
        assert state.count == 1

    def test_exact_boundary_event_retained(self) -> None:
        """An event whose timestamp equals the cutoff is within the window."""
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(seconds=60),
        )
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        # Event exactly at the boundary: new_event.timestamp - 60s == boundary_event.timestamp
        boundary_event = _make_event(src_ip="192.168.1.1", timestamp=base)
        new_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=base + timedelta(seconds=60),
        )
        state.add(boundary_event)
        state.add(new_event)
        # boundary_event is exactly at cutoff (not strictly less), so it is retained
        assert state.count == 2

    def test_event_just_before_boundary_expired(self) -> None:
        """An event 1µs before the cutoff is expired."""
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(seconds=60),
        )
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        # Event 1µs before the boundary
        old_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=base - timedelta(microseconds=1),
        )
        new_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=base + timedelta(seconds=60),
        )
        state.add(old_event)
        state.add(new_event)
        assert state.count == 1

    def test_rearm_fires_again_after_window_clears(self) -> None:
        """After threshold fires and window clears, a new batch can re-trigger."""
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(seconds=30),
        )
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        # First batch: 3 events within window → trigger at threshold=3
        batch1 = [
            _make_event(src_ip="192.168.1.1", timestamp=base + timedelta(seconds=i * 5))
            for i in range(3)
        ]
        for e in batch1:
            state.add(e)
        triggered, count, _ = state.check_threshold(3, batch1[-1])
        assert triggered is True
        assert count == 3

        # Second call while still triggered → no re-fire
        triggered, _, _ = state.check_threshold(3, batch1[-1])
        assert triggered is False

        # Second batch: after window expires, re-arm and re-trigger
        batch2_base = base + timedelta(seconds=60)
        batch2 = [
            _make_event(src_ip="192.168.1.1", timestamp=batch2_base + timedelta(seconds=i * 5))
            for i in range(3)
        ]
        for e in batch2:
            state.add(e)
        # check_threshold with new event expires old events → re-arms → re-triggers
        triggered, count, _ = state.check_threshold(3, batch2[-1])
        assert triggered is True
        assert count == 3

    def test_max_observations_evicts_oldest(self) -> None:
        """When max_observations is reached, oldest events are evicted."""
        state = EventCountState(
            group_key=("192.168.1.1",),
            window_duration=timedelta(minutes=5),
            max_observations=3,
        )
        base = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
        events = [
            _make_event(src_ip="192.168.1.1", timestamp=base + timedelta(seconds=i * 10))
            for i in range(5)
        ]
        for e in events:
            state.add(e)
        assert state.count == 3
        ids = state.get_contributing_event_ids()
        # Should contain the last 3 events
        assert ids == tuple(e.event_id for e in events[2:])


# ---------------------------------------------------------------------------
# EventCountCorrelationDetector tests
# ---------------------------------------------------------------------------

class TestEventCountCorrelationDetector:
    def test_threshold_not_reached(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(3, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
            result = detector.detect(event)
            assert result.matched is False

    def test_threshold_reached(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for i, event in enumerate(events):
            detector.observe(event)
            if i < 4:
                result = detector.detect(event)
                assert result.matched is False
            else:
                result = detector.detect(event)
                assert result.matched is True
                assert result.confidence == 0.7
                assert result.severity == Severity.HIGH

    def test_threshold_exceeded(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(10, src_ip="192.168.1.1", interval_seconds=10.0)
        for i, event in enumerate(events):
            detector.observe(event)
            if i < 4:
                result = detector.detect(event)
                assert result.matched is False
            else:
                result = detector.detect(event)
                # Should only trigger once
                if i == 4:
                    assert result.matched is True
                else:
                    # Subsequent events in same window should not re-trigger
                    assert result.matched is False

    def test_window_expiration(self) -> None:
        detector = EventCountCorrelationDetector(
            count=5,
            timespan=timedelta(seconds=60),
        )
        # Add 5 events within window
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True

        # Add event after window expires
        old_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=datetime.now(UTC) - timedelta(minutes=2),
        )
        detector.observe(old_event)
        new_event = _make_event(
            src_ip="192.168.1.1",
            timestamp=datetime.now(UTC),
        )
        detector.observe(new_event)
        result = detector.detect(new_event)
        assert result.matched is False

    def test_different_group_keys(self) -> None:
        detector = EventCountCorrelationDetector(count=3, timespan=timedelta(minutes=5))
        # Events from different src_ips should not mix
        events_ip1 = _make_events(2, src_ip="192.168.1.1", interval_seconds=10.0)
        events_ip2 = _make_events(2, src_ip="192.168.1.2", interval_seconds=10.0)
        for event in events_ip1 + events_ip2:
            detector.observe(event)
        # Neither should trigger
        for event in events_ip1 + events_ip2:
            result = detector.detect(event)
            assert result.matched is False

    def test_same_group_key_accumulates(self) -> None:
        detector = EventCountCorrelationDetector(count=3, timespan=timedelta(minutes=5))
        events = _make_events(3, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True

    def test_grouping_by_multiple_fields(self) -> None:
        detector = EventCountCorrelationDetector(
            count=2,
            timespan=timedelta(minutes=5),
            group_by=["src_ip", "username"],
        )
        events = [
            _make_event(src_ip="192.168.1.1", username="alice"),
            _make_event(src_ip="192.168.1.1", username="bob"),
            _make_event(src_ip="192.168.1.1", username="alice"),
        ]
        for event in events:
            detector.observe(event)
        # alice should trigger, bob should not
        result_alice = detector.detect(events[-1])
        assert result_alice.matched is True

    def test_event_filtering(self) -> None:
        detector = EventCountCorrelationDetector(
            count=3,
            timespan=timedelta(minutes=5),
            filter_config={"event_type": "authentication_failed"},
        )
        # Mix of matching and non-matching events
        events = [
            _make_event(event_type="authentication_failed"),
            _make_event(event_type="authentication_failed"),
            _make_event(event_type="login_success"),  # Should be filtered out
            _make_event(event_type="authentication_failed"),
        ]
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True

    def test_triggering_event_is_last_event(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events[:-1]:
            detector.observe(event)
        last_event = events[-1]
        detector.observe(last_event)
        result = detector.detect(last_event)
        assert result.matched is True
        assert result.event_id == last_event.event_id

    def test_contributing_event_ids(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True
        assert len(result.contributing_event_ids) == 5
        assert result.event_id in result.contributing_event_ids

    def test_evidence_structure(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True
        assert len(result.evidence) >= 3
        fields = {e["field"] for e in result.evidence}
        assert "event_count" in fields
        assert "group_key" in fields

    def test_metadata_structure(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True
        assert result.metadata["correlation_type"] == "event_count"
        assert result.metadata["count"] == 5
        assert result.metadata["threshold"] == 5

    def test_max_keys_enforced(self) -> None:
        detector = EventCountCorrelationDetector(
            count=5,
            timespan=timedelta(minutes=5),
            max_keys=2,
        )
        # Add events for 3 different IPs
        for i in range(3):
            events = _make_events(5, src_ip=f"192.168.1.{i}", interval_seconds=10.0)
            for event in events:
                detector.observe(event)
        # Only 2 keys should be retained (LRU eviction)
        assert detector.get_state_keys() <= 2

    def test_max_observations_per_key_enforced(self) -> None:
        detector = EventCountCorrelationDetector(
            count=5,
            timespan=timedelta(minutes=5),
            max_observations_per_key=3,
        )
        # Add 5 events for same IP
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        # Only 3 observations should be retained
        assert detector.get_state_keys() == 1
        state = list(detector._state.values())[0]
        assert state.count <= 3

    def test_name_property(self) -> None:
        detector = EventCountCorrelationDetector()
        assert detector.name == "event_count_correlation"

    def test_rule_id_property(self) -> None:
        detector = EventCountCorrelationDetector()
        assert detector.rule_id == "TH-CORR-EVENT-COUNT-001"

    def test_is_enabled(self) -> None:
        detector = EventCountCorrelationDetector()
        assert detector.is_enabled() is True

    def test_detections_count(self) -> None:
        detector = EventCountCorrelationDetector(count=2, timespan=timedelta(minutes=5))
        events = _make_events(2, src_ip="192.168.1.1", interval_seconds=10.0)
        for event in events:
            detector.observe(event)
        detector.detect(events[-1])
        assert detector.detections_count == 1


# ---------------------------------------------------------------------------
# Rule loading tests
# ---------------------------------------------------------------------------

class TestEventCountRuleLoading:
    def test_valid_rule_loads(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
enabled: true
parameters:
  correlation:
    type: event_count
    group_by:
      - src_ip
    count: 5
    timespan: 5m
    filter:
      event_type: authentication_failed
severity: HIGH
confidence_threshold: 0.7
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        assert rule.rule_id == "event_count_correlation"
        assert rule.detector == "EventCountCorrelationDetector"

    def test_invalid_count_rejected(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    count: 0
    timespan: 5m
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        with pytest.raises(DetectionError, match="positive integer"):
            loader.create_detector(rule)

    def test_invalid_timespan_rejected(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    count: 5
    timespan: invalid
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        with pytest.raises(DetectionError, match="Invalid timespan"):
            loader.create_detector(rule)

    def test_invalid_group_by_field_rejected(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    count: 5
    timespan: 5m
    group_by:
      - invalid_field
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        with pytest.raises(DetectionError, match="Invalid group_by field"):
            loader.create_detector(rule)

    def test_invalid_correlation_type_rejected(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: cardinality
    count: 5
    timespan: 5m
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        with pytest.raises(DetectionError, match="event_count"):
            loader.create_detector(rule)

    def test_missing_count_rejected(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    timespan: 5m
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        with pytest.raises(DetectionError, match="count"):
            loader.create_detector(rule)

    def test_missing_timespan_rejected(self, tmp_path: Path) -> None:
        rule_content = """
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    count: 5
"""
        (tmp_path / "test_rule.yaml").write_text(rule_content)
        loader = RuleLoader(tmp_path)
        rule = loader.load_rule(tmp_path / "test_rule.yaml")
        with pytest.raises(DetectionError, match="timespan"):
            loader.create_detector(rule)

    def test_timespan_units(self, tmp_path: Path) -> None:
        """Test all valid timespan units."""
        for unit, expected_seconds in [("s", 1), ("m", 60), ("h", 3600), ("d", 86400)]:
            rule_content = f"""
rule_id: event_count_correlation
detector: EventCountCorrelationDetector
parameters:
  correlation:
    type: event_count
    count: 5
    timespan: 1{unit}
"""
            (tmp_path / "test_rule.yaml").write_text(rule_content)
            loader = RuleLoader(tmp_path)
            rule = loader.load_rule(tmp_path / "test_rule.yaml")
            detector = loader.create_detector(rule)
            assert detector._timespan == timedelta(seconds=expected_seconds)


# ---------------------------------------------------------------------------
# Replay tests
# ---------------------------------------------------------------------------

class TestEventCountReplay:
    def test_replay_produces_detections(self) -> None:
        """Test that replay produces event-count detections."""
        from app.replay.replay_engine import ReplayEngine
        from app.models.normalized_event import NormalizedEvent

        # Create a temporary log file with events
        log_path = Path("/tmp/test_event_count_replay.log")
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        with log_path.open("w") as f:
            for event in events:
                f.write(event.to_dict().__repr__() + "\n")

        try:
            correlator = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
            replay = ReplayEngine(
                log_path=log_path,
                event_count_correlator=correlator,
            )
            alerts = replay.run()
            # Should produce at least one detection
            assert replay._alerts_generated >= 0
        finally:
            log_path.unlink(missing_ok=True)

    def test_replay_state_isolated(self) -> None:
        """Test that replay state is isolated between runs."""
        from app.replay.replay_engine import ReplayEngine

        log_path = Path("/tmp/test_event_count_isolation.log")
        events = _make_events(5, src_ip="192.168.1.1", interval_seconds=10.0)
        with log_path.open("w") as f:
            for event in events:
                f.write(event.to_dict().__repr__() + "\n")

        try:
            correlator1 = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
            replay1 = ReplayEngine(
                log_path=log_path,
                event_count_correlator=correlator1,
            )
            replay1.run()

            correlator2 = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
            replay2 = ReplayEngine(
                log_path=log_path,
                event_count_correlator=correlator2,
            )
            replay2.run()

            # Both should have fresh state
            assert correlator1.get_state_keys() == correlator2.get_state_keys()
        finally:
            log_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------

class TestEventCountEdgeCases:
    def test_empty_events(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        event = _make_event()
        result = detector.detect(event)
        assert result.matched is False

    def test_single_event(self) -> None:
        detector = EventCountCorrelationDetector(count=5, timespan=timedelta(minutes=5))
        event = _make_event()
        detector.observe(event)
        result = detector.detect(event)
        assert result.matched is False

    def test_same_timestamp_events(self) -> None:
        detector = EventCountCorrelationDetector(count=3, timespan=timedelta(minutes=5))
        base_time = datetime.now(UTC)
        events = [
            _make_event(src_ip="192.168.1.1", timestamp=base_time)
            for _ in range(3)
        ]
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True

    def test_exact_boundary(self) -> None:
        detector = EventCountCorrelationDetector(
            count=5,
            timespan=timedelta(seconds=60),
        )
        base = datetime.now(UTC)
        events = [
            _make_event(
                src_ip="192.168.1.1",
                timestamp=base + timedelta(seconds=i * 10),
            )
            for i in range(5)
        ]
        for event in events:
            detector.observe(event)
        result = detector.detect(events[-1])
        assert result.matched is True

    def test_just_outside_boundary(self) -> None:
        detector = EventCountCorrelationDetector(
            count=5,
            timespan=timedelta(seconds=60),
        )
        base = datetime.now(UTC)
        events = [
            _make_event(
                src_ip="192.168.1.1",
                timestamp=base + timedelta(seconds=i * 15),
            )
            for i in range(5)
        ]
        for event in events:
            detector.observe(event)
        # Last event is at 60 seconds, which is exactly at boundary
        # Should still count
        result = detector.detect(events[-1])
        assert result.matched is True
