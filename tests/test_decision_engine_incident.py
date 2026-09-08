"""Integration tests for DecisionEngine incident correlation (Phase 4.8.2)."""

from uuid import UUID, uuid4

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
    event_id: UUID | None = None,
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
