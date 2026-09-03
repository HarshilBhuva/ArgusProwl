"""Tests for EntityBehaviorDetector."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest

from app.behavior.entity_behavior_detector import EntityBehaviorDetector, VALID_DIMENSION_FIELDS, VALID_ENTITY_TYPES
from app.behavior.entity_behavior_service import EntityBehaviorService
from app.constants.severity import Severity
from app.models.detection_result import DetectionResult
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


class TestEntityBehaviorDetectorCreation:
    """Tests for EntityBehaviorDetector creation."""

    def test_creation_valid(self) -> None:
        """Test creation with valid parameters."""
        detector = EntityBehaviorDetector(
            name="test_rule",
            entity_type="hostname",
            dimension_field="process_name",
        )
        assert detector.name == "test_rule"
        assert detector.entity_type == "hostname"
        assert detector.dimension_field == "process_name"
        assert detector.is_enabled() is True

    def test_creation_invalid_entity_type(self) -> None:
        """Test creation with invalid entity_type raises."""
        with pytest.raises(ValueError, match="Invalid entity_type"):
            EntityBehaviorDetector(
                name="test_rule",
                entity_type="invalid_type",
                dimension_field="process_name",
            )

    def test_creation_invalid_dimension_field(self) -> None:
        """Test creation with invalid dimension_field raises."""
        with pytest.raises(ValueError, match="Invalid dimension_field"):
            EntityBehaviorDetector(
                name="test_rule",
                entity_type="hostname",
                dimension_field="invalid_field",
            )

    def test_creation_invalid_confidence(self) -> None:
        """Test creation with invalid confidence raises."""
        with pytest.raises(ValueError, match="Confidence must be between"):
            EntityBehaviorDetector(
                name="test_rule",
                entity_type="hostname",
                dimension_field="process_name",
                confidence=1.5,
            )


class TestEntityBehaviorDetectorFirstSeen:
    """Tests for first-seen detection semantics."""

    def test_first_seen_new_entity_value(self) -> None:
        """Test detection when new entity+value is seen for first time."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        result = detector.detect(event)

        assert result.matched is True
        assert result.severity == Severity.INFO
        assert result.confidence == 1.0
        assert "malware.exe" in result.description
        assert "workstation01" in result.description

    def test_no_detection_repeated_value(self) -> None:
        """Test no detection for repeated entity+value."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # First detection
        detector.detect(event)

        # Second detection - should not match
        result = detector.detect(event)

        assert result.matched is False

    def test_first_seen_different_entity(self) -> None:
        """Test detection when same value is seen on different entity."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event1 = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )
        event2 = create_event(
            hostname="workstation02",
            process_name="malware.exe",
        )

        # First detection on workstation01
        detector.detect(event1)

        # Detection on workstation02 - should match
        result = detector.detect(event2)

        assert result.matched is True

    def test_first_seen_different_value(self) -> None:
        """Test detection when different value is seen for same entity."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event1 = create_event(
            hostname="workstation01",
            process_name="notepad.exe",
        )
        event2 = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # First detection
        detector.detect(event1)

        # Different value detection
        result = detector.detect(event2)

        assert result.matched is True

    def test_no_detection_missing_entity(self) -> None:
        """Test no detection when entity is missing."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname=None,  # Missing
            process_name="malware.exe",
        )

        result = detector.detect(event)

        assert result.matched is False

    def test_no_detection_missing_dimension(self) -> None:
        """Test no detection when dimension is missing."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name=None,  # Missing
        )

        result = detector.detect(event)

        assert result.matched is False


class TestEntityBehaviorDetectorDisabled:
    """Tests for disabled detector behavior."""

    def test_disabled_detector_no_detection(self) -> None:
        """Test disabled detector returns no match."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            enabled=False,
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        result = detector.detect(event)

        assert result.matched is False


class TestEntityBehaviorDetectorEvidence:
    """Tests for DetectionResult evidence formatting."""

    def test_evidence_format(self) -> None:
        """Test evidence contains required fields."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        result = detector.detect(event)

        assert result.matched is True
        assert len(result.evidence) > 0

        # Check evidence fields
        evidence_fields = {e["field"] for e in result.evidence}
        assert "entity_type" in evidence_fields
        assert "entity_id" in evidence_fields
        assert "dimension" in evidence_fields
        assert "first_value" in evidence_fields

    def test_metadata_bounded(self) -> None:
        """Test metadata is bounded."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        result = detector.detect(event)

        assert isinstance(result.metadata, dict)
        assert len(result.metadata) < 20  # Bounded metadata


class TestEntityBehaviorDetectorTimestamps:
    """Tests for timestamp handling."""

    def test_equal_timestamps_deterministic(self) -> None:
        """Test equal timestamps produce deterministic results."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        timestamp = datetime(2026, 9, 3, 10, 0, 0, tzinfo=UTC)

        event1 = create_event(
            hostname="workstation01",
            process_name="notepad.exe",
            timestamp=timestamp,
        )
        event2 = create_event(
            hostname="workstation01",
            process_name="malware.exe",
            timestamp=timestamp,
        )

        result1 = detector.detect(event1)
        result2 = detector.detect(event2)

        assert result1.matched is True
        assert result2.matched is True

    def test_out_of_order_events(self) -> None:
        """Test out-of-order events are handled correctly."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        timestamp_late = datetime(2026, 9, 3, 10, 0, 0, tzinfo=UTC)
        timestamp_early = datetime(2026, 9, 3, 9, 0, 0, tzinfo=UTC)

        # Late event first
        event_late = create_event(
            hostname="workstation01",
            process_name="malware.exe",
            timestamp=timestamp_late,
        )

        # Early event second
        event_early = create_event(
            hostname="workstation01",
            process_name="notepad.exe",
            timestamp=timestamp_early,
        )

        result_late = detector.detect(event_late)
        result_early = detector.detect(event_early)

        # Both should be first-seen (different values)
        assert result_late.matched is True
        assert result_early.matched is True


class TestEntityBehaviorDetectorEviction:
    """Tests for eviction behavior."""

    def test_profile_eviction_allows_new_first_seen(self) -> None:
        """Test that profile eviction allows value to be first-seen again."""
        service = EntityBehaviorService(max_profiles=2)
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        # Fill up profiles
        for i in range(3):
            event = create_event(
                hostname=f"host{i}",
                process_name="notepad.exe",
            )
            detector.detect(event)

        # First host was evicted, its value should be first-seen again
        event_repeat = create_event(
            hostname="host0",
            process_name="malware.exe",  # New value for host0
        )

        result = detector.detect(event_repeat)

        assert result.matched is True


class TestEntityBehaviorDetectorStatistics:
    """Tests for detector statistics."""

    def test_get_stats(self) -> None:
        """Test get_stats returns expected data."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        stats = detector.get_stats()

        assert stats["name"] == "first_seen_test"
        assert stats["entity_type"] == "hostname"
        assert stats["dimension_field"] == "process_name"
        assert stats["enabled"] is True
        assert stats["profile_count"] == 0


class TestEntityBehaviorDetectorValidCombinations:
    """Tests for valid entity/dimension combinations."""

    def test_all_valid_entity_types(self) -> None:
        """Test all valid entity types are accepted."""
        for entity_type in VALID_ENTITY_TYPES:
            detector = EntityBehaviorDetector(
                name="test",
                entity_type=entity_type,
                dimension_field="process_name",
            )
            assert detector.entity_type == entity_type

    def test_all_valid_dimension_fields(self) -> None:
        """Test all valid dimension fields are accepted."""
        for dimension_field in VALID_DIMENSION_FIELDS:
            detector = EntityBehaviorDetector(
                name="test",
                entity_type="hostname",
                dimension_field=dimension_field,
            )
            assert detector.dimension_field == dimension_field


class TestEntityBehaviorDetectorDetectionCount:
    """Tests for detection counting."""

    def test_detection_count_increments(self) -> None:
        """Test detection count increments on first-seen."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        detector.detect(event)

        stats = detector.get_stats()
        assert stats["detections_count"] == 1


class TestEntityBehaviorDetectorObserve:
    """Tests for observe() method."""

    def test_observe_creates_profile(self) -> None:
        """Test observe() creates the profile for the event."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # Profile should not exist yet
        profile_before = service.get_profile("hostname", "workstation01", "process_name")
        assert profile_before is None

        # Call observe first
        detector.observe(event)

        # Profile should exist now
        profile_after = service.get_profile("hostname", "workstation01", "process_name")
        assert profile_after is not None

    def test_observe_then_detect_is_first_seen(self) -> None:
        """Test that observe() followed by detect() produces first-seen detection."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # Call observe first
        detector.observe(event)

        # detect() should return first-seen (observe doesn't record the value)
        result = detector.detect(event)

        assert result.matched is True

    def test_detect_twice_no_second_detection(self) -> None:
        """Test that calling detect() twice doesn't produce two detections."""
        service = EntityBehaviorService()
        detector = EntityBehaviorDetector(
            name="first_seen_test",
            entity_type="hostname",
            dimension_field="process_name",
            behavior_service=service,
        )

        event = create_event(
            hostname="workstation01",
            process_name="malware.exe",
        )

        # First detect should match
        result1 = detector.detect(event)
        assert result1.matched is True

        # Second detect should not match (value already recorded)
        result2 = detector.detect(event)
        assert result2.matched is False
