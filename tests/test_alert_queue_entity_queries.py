"""Tests for Phase 4.8.3 — AlertQueue Entity-Centric and Incident-Centric Queries.

Covers:
- list_by_entity() with canonical entity-key semantics
- list_by_incident() with Alert.incident_id matching
- Sorting consistency with existing sort_alerts()
- Immutability invariants
- Entity-key consistency with EntityCorrelationService
- Backward compatibility (queue without entity correlation service)
- Concurrent-safe snapshot behavior
"""

from datetime import UTC, datetime
from threading import Thread
from uuid import UUID, uuid4

import pytest

from app.constants.lifecycle import AlertLifecycleState
from app.constants.priority import AlertPriority
from app.constants.severity import Severity
from app.correlation.entity_correlation_service import EntityCorrelationService
from app.incident.incident_service import IncidentService
from app.lifecycle import AlertQueue
from app.models.alert import Alert


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def make_alert(
    *,
    title: str = "Test Alert",
    severity: Severity = Severity.HIGH,
    priority: AlertPriority = AlertPriority.HIGH,
    lifecycle_state: AlertLifecycleState = AlertLifecycleState.OPEN,
    contextual_confidence: float | None = 0.85,
    host: str | None = "workstation-23",
    process_name: str | None = None,
    dst_ip: str | None = None,
    rule_id: str | None = "test_rule",
    created_at: datetime | None = None,
    alert_id: UUID | None = None,
    incident_id: UUID | None = None,
) -> Alert:
    """Helper to create a test alert with sensible defaults."""
    entity_context = {}
    if host is not None:
        entity_context["host"] = host
    if process_name is not None:
        entity_context["process_name"] = process_name
    if dst_ip is not None:
        entity_context["dst_ip"] = dst_ip

    # Only set entity_context if it has at least one field
    entity_context_value = entity_context if entity_context else None

    return Alert(
        title=title,
        description=f"Test alert: {title}",
        severity=severity,
        source="test_source",
        alert_id=alert_id or uuid4(),
        created_at=created_at or datetime(2026, 8, 31, 12, 0, 0, tzinfo=UTC),
        metadata={"rule_id": rule_id} if rule_id else {},
        entity_context=entity_context_value,
        priority=priority,
        contextual_confidence=contextual_confidence,
        lifecycle_state=lifecycle_state,
