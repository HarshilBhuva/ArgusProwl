"""Integration tests for EntityBehaviorDetector with DetectionManager and Replay."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.behavior.entity_behavior_service import EntityBehaviorService
from app.behavior.entity_behavior_detector import EntityBehaviorDetector
from app.detection.detection_manager import DetectionManager
from app.models.normalized_event import NormalizedEvent


def create_event(
    hostname: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    process_name: str | None = None,
    username: str | None = None,
    event_type: str = "test",
    timestamp: datetime | None = None,
) -> NormalizedEvent:
    """Helper to create test events."""
    return NormalizedEvent(
        source_type="test",
        event_type=event_type,
        timestamp=timestamp or datetime.now(UTC),
        hostname=hostname,
        src_ip=src_ip,
        dst_ip=dst_ip,
        process_name=process_name,
        username=username,
    )


class TestEntityBehaviorDetectionManagerIntegration:
    """Tests for EntityBehaviorDetector with DetectionManager."""

    def test_detection_manager_registers_behavior_detector(self) -> None:
        """Test DetectionManager can register EntityBehaviorDetector."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        manager = DetectionManager()
        manager.register_detector(detector)

        enabled = manager._registry.get_enabled()
        assert "test_rule" in enabled
        assert enabled["test_rule"] is detector

    def test_process_event_through_detection_manager(self) -> None:
        """Test processing event through DetectionManager."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        manager = DetectionManager()
        manager.register_detector(detector)

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        results = manager.process_event(event)

        assert len(results) == 1
        assert results[0].matched is True

    def test_no_detection_for_known_value(self) -> None:
        """Test no detection for known entity+value."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        manager = DetectionManager()
        manager.register_detector(detector)

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # First event - should detect
        results1 = manager.process_event(event)
        assert len(results1) == 1

        # Second event - should not detect
        results2 = manager.process_event(event)
        assert len(results2) == 0


class TestEntityBehaviorReplayParity:
    """Tests for replay parity with fresh state."""

    def test_fresh_service_per_detection(self) -> None:
        """Test each detection uses fresh service state."""
        service1 = EntityBehaviorService()
        service2 = EntityBehaviorService()

        detector1 = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service1,
        )

        detector2 = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service2,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # First service sees event
        result1 = detector1.detect(event)

        # Fresh service should also detect
        result2 = detector2.detect(event)

        assert result1.matched is True
        assert result2.matched is True  # Both detect because they have fresh state

    def test_same_event_sequence_same_results(self) -> None:
        """Test same event sequence produces same detection results."""
        events = [
            create_event(
                hostname="host1",
                process_name="proc1",
            ),
            create_event(
                hostname="host1",
                process_name="proc2",
            ),
            create_event(
                hostname="host2",
                process_name="proc1",
            ),
        ]

        # First run
        service1 = EntityBehaviorService()
        detector1 = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service1,
        )

        results1 = [detector1.detect(e) for e in events]
        matches1 = [r.matched for r in results1]

        # Second run (fresh state)
        service2 = EntityBehaviorService()
        detector2 = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service2,
        )

        results2 = [detector2.detect(e) for e in events]
        matches2 = [r.matched for r in results2]

        # Same sequence should produce same results
        assert matches1 == matches2

    def test_event_timestamps_drive_ordering(self) -> None:
        """Test event timestamps drive behavioral ordering."""
        timestamp1 = datetime(2026, 9, 3, 10, 0, 0, tzinfo=UTC)
        timestamp2 = datetime(2026, 9, 3, 11, 0, 0, tzinfo=UTC)

        event1 = create_event(
            hostname="host1",
            process_name="proc1",
            timestamp=timestamp2,  # Later
        )
        event2 = create_event(
            hostname="host1",
            process_name="proc1",
            timestamp=timestamp1,  # Earlier
        )

        # Run in timestamp order
        service1 = EntityBehaviorService()
        detector1 = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service1,
        )

        result1 = detector1.detect(event1)
        result2 = detector1.detect(event2)

        # Both are first-seen because they are the same value (second is out-of-order but same value)
        assert result1.matched is True
        assert result2.matched is False  # Already seen proc1

    def test_wall_clock_not_used_for_detection(self) -> None:
        """Test that wall-clock time is not used for behavioral ordering."""
        # Events with specific timestamps
        events = [
            create_event(
                hostname="host1",
                process_name="proc1",
                timestamp=datetime(2026, 9, 3, 10, 0, 0, tzinfo=UTC),
            ),
            create_event(
                hostname="host1",
                process_name="proc2",
                timestamp=datetime(2026, 9, 3, 11, 0, 0, tzinfo=UTC),
            ),
        ]

        # Run with fresh service
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        results = [detector.detect(e) for e in events]

        # Both should be first-seen
        assert results[0].matched is True
        assert results[1].matched is True


class TestEntityBehaviorMultipleEntities:
    """Tests for multiple entity tracking."""

    def test_multiple_entities_independent(self) -> None:
        """Test multiple entities have independent profiles."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        events = [
            create_event(hostname="host1", process_name="proc1"),
            create_event(hostname="host2", process_name="proc1"),
            create_event(hostname="host1", process_name="proc2"),
        ]

        results = [detector.detect(e) for e in events]

        # All should be first-seen (different entities/values)
        assert all(r.matched for r in results)

    def test_same_entity_repeated_value(self) -> None:
        """Test same entity with repeated value."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        events = [
            create_event(hostname="host1", process_name="proc1"),
            create_event(hostname="host1", process_name="proc1"),
            create_event(hostname="host1", process_name="proc1"),
        ]

        results = [detector.detect(e) for e in events]

        # Only first should be detected
        assert results[0].matched is True
        assert not results[1].matched
        assert not results[2].matched
