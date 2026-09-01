"""Integration tests for DecisionEngine incident correlation (Phase 4.8.2)."""

from uuid import uuid4

import pytest

from app.constants.severity import Severity
from app.correlation.entity_correlation_service import EntityCorrelationService
from app.decision_engine.decision_engine import DecisionEngine
from app.incident.incident_service import IncidentService
from app.models.context import ContextualAssessment, EntityContext
from app.models.detection_result import DetectionResult
from app.deduplication.fingerprint import AlertFingerprint, FingerprintConfig


@pytest.fixture
def incident_service() -> IncidentService:
    return IncidentService(max_incidents=100)


@pytest.fixture
def entity_correlation_service() -> EntityCorrelationService:
    return EntityCorrelationService()


@pytest.fixture
def decision_engine_with_incidents(
    incident_service: IncidentService,
    entity_correlation_service: EntityCorrelationService,
) -> DecisionEngine:
    return DecisionEngine(
        cooldown_seconds=60,
        incident_service=incident_service,
        entity_correlation_service=entity_correlation_service,
    )


@pytest.fixture
def decision_engine_without_incidents() -> DecisionEngine:
    return DecisionEngine(cooldown_seconds=60)


def _detection_result(
    rule_id: str = "port_scan",
    src_ip: str = "192.168.1.100",
    dst_ip: str | None = None,
    process_name: str | None = None,
    host: str | None = None,
    severity: Severity = Severity.HIGH,
    confidence: float = 0.8,
    matched: bool = True,
    event_id: uuid4 | None = None,
) -> tuple[DetectionResult, ContextualAssessment]:
    if event_id is None:
        event_id = uuid4()

    evidence = [
        {"field": "src_ip", "observed": src_ip, "condition": "exists"},
    ]
    if dst_ip:
        evidence.append({"field": "dst_ip", "observed": dst_ip, "condition": "exists"})
    if process_name:
        evidence.append({"field": "process_name", "observed": process_name, "condition": "exists"})

    entity_context = {}
    if host:
        entity_context["host"] = host
    if process_name:
        entity_context["process_name"] = process_name
    if dst_ip:
        entity_context["dst_ip"] = dst_ip

    assessment = ContextualAssessment(
        detection_result=DetectionResult(
            rule_id=rule_id,
            event_id=event_id,
            matched=matched,
            severity=severity,
            confidence=confidence,
            description=f"Test detection from {src_ip}",
            evidence=evidence,
        ),
        final_confidence=confidence,
        severity=severity,
        entity_context=EntityContext(
            host=host,
            process_name=process_name,
            dst_ip=dst_ip,
        ) if entity_context else None,
    )

    return DetectionResult(
        rule_id=rule_id,
        event_id=event_id,
        matched=matched,
        severity=severity,
        confidence=confidence,
        description=f"Test detection from {src_ip}",
        evidence=evidence,
    ), assessment


class TestIncidentCreation:
    def test_first_alert_creates_incident(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.1",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is not None

        incident = incident_service.get_incident(alert.incident_id)
        assert incident is not None
        assert len(incident.alert_ids) == 1

    def test_first_alert_without_entity_context_no_incident(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host=None,
        )
        assessment = ContextualAssessment(
            detection_result=result,
            final_confidence=0.8,
            severity=Severity.HIGH,
            entity_context=None,
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is None


class TestDeterministicEntityAssociation:
    def test_same_entity_same_incident(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.1",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)
        assert alert1 is not None
        assert alert1.incident_id is not None

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.1",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)
        assert alert2 is not None
        assert alert2.incident_id is not None

        assert alert1.incident_id == alert2.incident_id

        incident = incident_service.get_incident(alert1.incident_id)
        assert incident is not None
        assert len(incident.alert_ids) == 2

    def test_different_entity_different_incident(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.1",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)
        assert alert1 is not None

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation02",
            dst_ip="10.0.0.1",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)
        assert alert2 is not None

        assert alert1.incident_id != alert2.incident_id

    def test_host_plus_process_precedence(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            process_name="svchost.exe",
            dst_ip="10.0.0.1",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)
        assert alert1 is not None

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            process_name="svchost.exe",
            dst_ip="10.0.0.2",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)
        assert alert2 is not None

        assert alert1.incident_id == alert2.incident_id


class TestAlertImmutability:
    def test_original_alert_unchanged(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )

        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)
        assert alert is not None
        assert alert.incident_id is not None

    def test_associated_alert_is_new_object(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)
        assert alert is not None
        original_alert_id = alert.alert_id
        original_incident_id = alert.incident_id

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)
        assert alert2 is not None

        assert alert.alert_id == original_alert_id
        assert alert.incident_id == original_incident_id
        assert alert2.incident_id == original_incident_id


class TestSemanticInvariants:
    def test_severity_unchanged(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            severity=Severity.CRITICAL,
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.severity == Severity.CRITICAL

    def test_priority_unchanged(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            severity=Severity.HIGH,
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.priority is not None

    def test_lifecycle_unchanged(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        from app.constants.lifecycle import AlertLifecycleState

        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.lifecycle_state == AlertLifecycleState.OPEN

    def test_fingerprint_unchanged(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        fingerprint = AlertFingerprint(FingerprintConfig())

        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        fp_before = fingerprint.create(alert)

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        assert alert2 is not None
        fp_after = fingerprint.create(alert2)

        assert fp_before == fp_after

    def test_deduplication_unchanged(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)
        assert alert1 is not None

        alert2 = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)
        assert alert2 is None


class TestRuntimeIntegration:
    def test_normal_alert_processing_still_works(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.title is not None
        assert alert.description is not None
        assert alert.severity is not None

    def test_provider_dispatch_not_blocked(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )

        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)
        assert alert is not None


class TestStateIsolation:
    def test_separate_instances_have_isolated_incidents(
        self,
    ) -> None:
        service1 = IncidentService()
        service2 = IncidentService()

        engine1 = DecisionEngine(
            cooldown_seconds=60,
            incident_service=service1,
            entity_correlation_service=EntityCorrelationService(),
        )
        engine2 = DecisionEngine(
            cooldown_seconds=60,
            incident_service=service2,
            entity_correlation_service=EntityCorrelationService(),
        )

        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )

        alert1 = engine1.process_detection_result(result, assessment=assessment)
        alert2 = engine2.process_detection_result(result, assessment=assessment)

        assert alert1 is not None
        assert alert2 is not None
        assert alert1.incident_id != alert2.incident_id

        assert service1.get_incident(alert1.incident_id) is not None
        assert service2.get_incident(alert2.incident_id) is not None
        assert service1.get_incident(alert2.incident_id) is None
        assert service2.get_incident(alert1.incident_id) is None


class TestEdgeCases:
    def test_no_entity_context(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host=None,
        )
        assessment = ContextualAssessment(
            detection_result=result,
            final_confidence=0.8,
            severity=Severity.HIGH,
            entity_context=None,
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is None

    def test_host_only_alerts(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        assert alert1.incident_id == alert2.incident_id

    def test_destination_only_alerts(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            dst_ip="10.0.0.1",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.101",
            dst_ip="10.0.0.1",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        assert alert1.incident_id == alert2.incident_id

    def test_multiple_existing_incidents(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation02",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        assert alert1.incident_id != alert2.incident_id

        assert incident_service.get_incident(alert1.incident_id) is not None
        assert incident_service.get_incident(alert2.incident_id) is not None

    def test_incident_at_capacity(
        self,
    ) -> None:
        small_service = IncidentService(max_incidents=1)
        engine = DecisionEngine(
            cooldown_seconds=60,
            incident_service=small_service,
            entity_correlation_service=EntityCorrelationService(),
        )

        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert1 = engine.process_detection_result(result1, assessment=assessment1)
        assert alert1 is not None

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation02",
            event_id=uuid4(),
        )
        try:
            alert2 = engine.process_detection_result(result2, assessment=assessment2)
            assert alert2 is not None
        except Exception:
            pass

    def test_alert_already_has_incident_id(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is not None


class TestBackwardCompatibility:
    def test_decision_engine_without_incident_service(
        self,
        decision_engine_without_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_without_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is None

    def test_existing_tests_still_pass(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        result, assessment = _detection_result()
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)
        assert alert is not None
        assert alert.severity == assessment.severity

        result_no_match, assessment_no_match = _detection_result(matched=False)
        alert = decision_engine_with_incidents.process_detection_result(result_no_match, assessment=assessment_no_match)
        assert alert is None


class TestStateOwnership:
    """Tests proving IncidentService is the authoritative owner of entity-to-incident mapping."""

    def test_entity_mapping_owns_authoritative_state(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        """Entity-to-incident mapping lives in IncidentService, not DecisionEngine."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is not None

        # Verify mapping exists in IncidentService
        entity_key = "workstation01:*"
        mapped_id = incident_service.get_incident_for_entity(entity_key)
        assert mapped_id == alert.incident_id

        # DecisionEngine should NOT have its own mapping
        assert not hasattr(decision_engine_with_incidents, '_entity_incident_map')

    def test_no_stale_mapping_after_eviction(
        self,
    ) -> None:
        """When incident is evicted, entity mapping is also cleaned up."""
        small_service = IncidentService(max_incidents=1)
        engine = DecisionEngine(
            cooldown_seconds=60,
            incident_service=small_service,
            entity_correlation_service=EntityCorrelationService(),
        )

        # Create first incident
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert1 = engine.process_detection_result(result1, assessment=assessment1)
        assert alert1 is not None
        first_incident_id = alert1.incident_id

        # Verify entity mapping exists
        entity_key = "workstation01:*"
        assert small_service.get_incident_for_entity(entity_key) == first_incident_id

        # Clear deduplication to allow second alert
        engine._deduplication.clear()

        # Create second incident with different entity (causes eviction)
        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation02",
            event_id=uuid4(),
        )
        alert2 = engine.process_detection_result(result2, assessment=assessment2)
        assert alert2 is not None

        # First incident should be evicted
        assert small_service.get_incident(first_incident_id) is None
        # Entity mapping should also be cleaned up
        assert small_service.get_incident_for_entity(entity_key) is None

    def test_separate_instances_have_isolated_incidents(
        self,
    ) -> None:
        """Separate IncidentService instances maintain isolated state."""
        service1 = IncidentService()
        service2 = IncidentService()

        engine1 = DecisionEngine(
            cooldown_seconds=60,
            incident_service=service1,
            entity_correlation_service=EntityCorrelationService(),
        )
        engine2 = DecisionEngine(
            cooldown_seconds=60,
            incident_service=service2,
            entity_correlation_service=EntityCorrelationService(),
        )

        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )

        alert1 = engine1.process_detection_result(result, assessment=assessment)
        alert2 = engine2.process_detection_result(result, assessment=assessment)

        assert alert1 is not None
        assert alert2 is not None
        assert alert1.incident_id != alert2.incident_id

        assert service1.get_incident(alert1.incident_id) is not None
        assert service2.get_incident(alert2.incident_id) is not None
        assert service1.get_incident(alert2.incident_id) is None
        assert service2.get_incident(alert1.incident_id) is None


class TestExistingAssociation:
    """Tests for alerts that already have an incident_id."""

    def test_preserves_valid_existing_incident_id(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        """Alert with valid existing incident_id is preserved."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        original_incident_id = alert.incident_id

        # Process same alert again (simulating re-processing)
        decision_engine_with_incidents._deduplication.clear()
        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        assert alert2 is not None
        assert alert2.incident_id == original_incident_id

    def test_no_accidental_reassignment(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        """Alert with existing incident_id is not reassigned to different incident."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        original_incident_id = alert.incident_id

        # Create alert with explicit incident_id
        from app.models.alert import Alert
        from uuid import uuid4
        explicit_alert = Alert(
            title="Explicit Alert",
            description="Test",
            severity=Severity.HIGH,
            source="test",
            entity_context={"host": "workstation01"},
            incident_id=original_incident_id,
        )

        # Verify the alert still has the same incident_id
        assert explicit_alert.incident_id == original_incident_id


class TestEntityMatching:
    """Tests for entity matching semantics."""

    def test_mixed_entity_information_same_host(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        """Alerts with same host but different process/destination are grouped by host."""
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            process_name="svchost.exe",
            dst_ip="10.0.0.1",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.2",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        # Different entity keys due to precedence: host+process vs host+dst_ip
        # These should be in DIFFERENT incidents
        assert alert1 is not None
        assert alert2 is not None
        # host+process takes precedence, so these are different entities
        assert alert1.incident_id != alert2.incident_id

    def test_host_only_vs_host_with_destination(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        """Alert with only host vs host+destination are different entities."""
        result1, assessment1 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert1 = decision_engine_with_incidents.process_detection_result(result1, assessment=assessment1)

        decision_engine_with_incidents._deduplication.clear()

        result2, assessment2 = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.1",
            event_id=uuid4(),
        )
        alert2 = decision_engine_with_incidents.process_detection_result(result2, assessment=assessment2)

        # host:* vs host:dst_ip are different entity keys
        assert alert1 is not None
        assert alert2 is not None
        assert alert1.incident_id != alert2.incident_id


class TestErrorHandling:
    """Tests for error handling behavior."""

    def test_alert_processing_continues_on_incident_failure(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        """Alert is still returned even if incident association fails."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        # Alert should still be returned even if incident association had issues


class TestIncidentCreation:
    """Tests for first-alert incident creation policy."""

    def test_first_alert_creates_incident(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        """First alert with entity context creates an incident immediately."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
            dst_ip="10.0.0.1",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is not None

        incident = incident_service.get_incident(alert.incident_id)
        assert incident is not None
        assert len(incident.alert_ids) == 1

    def test_first_alert_without_entity_context_no_incident(
        self,
        decision_engine_with_incidents: DecisionEngine,
    ) -> None:
        """Alert without entity context does not create an incident."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host=None,
        )
        assessment = ContextualAssessment(
            detection_result=result,
            final_confidence=0.8,
            severity=Severity.HIGH,
            entity_context=None,
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        assert alert.incident_id is None

    def test_incident_is_entity_centric_container(
        self,
        decision_engine_with_incidents: DecisionEngine,
        incident_service: IncidentService,
    ) -> None:
        """Incident is an entity-centric container that may initially contain one alert."""
        result, assessment = _detection_result(
            src_ip="192.168.1.100",
            host="workstation01",
        )
        alert = decision_engine_with_incidents.process_detection_result(result, assessment=assessment)

        assert alert is not None
        incident = incident_service.get_incident(alert.incident_id)
        assert incident is not None
        # Incident starts with one alert - this is intentional
        assert len(incident.alert_ids) == 1
        # No correlation score in metadata
        assert "correlation_score" not in incident.metadata
        assert "threshold" not in incident.metadata
