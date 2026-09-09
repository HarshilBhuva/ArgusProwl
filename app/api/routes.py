"""API routes for the HTTP layer.

Thin API layer that delegates to existing ArgusProwl services.
The API layer MUST NOT implement detection, correlation, or security decisions.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from app.api.response_models import (
    AlertResponse,
    AlertSearchResponse,
    HealthComponent,
    HealthResponse,
    MetricItem,
    MetricsResponse,
)
from app.constants.lifecycle import AlertLifecycleState
from app.constants.priority import AlertPriority
from app.constants.severity import Severity

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["Threat Hunter API"])

# Operational health endpoint (no prefix, for compatibility)
operational_router = APIRouter(tags=["Operational"])


def _build_health_response(status) -> HealthResponse:
    """Build a structured health response from SystemStatus."""
    from app.models.system_status import SystemStatus

    if not isinstance(status, SystemStatus):
        # Fallback for unexpected types
        return HealthResponse(
            status="unhealthy",
            version="unknown",
            uptime_seconds=0.0,
            checked_at=datetime.now(timezone.utc),
            components=[],
        )

    components = [
        HealthComponent(
            name=comp.name,
            status=comp.status.value if hasattr(comp.status, "value") else str(comp.status),
            message=comp.message,
        )
        for comp in status.components
    ]

    return HealthResponse(
        status=status.status.value if hasattr(status.status, "value") else str(status.status),
        version=status.version,
        uptime_seconds=status.uptime_seconds,
        checked_at=status.checked_at,
        components=components,
    )


def _build_metrics_response(snapshot) -> MetricsResponse:
    """Build a structured metrics response from MetricsSnapshot."""
    from app.models.metrics_snapshot import MetricsSnapshot

    if not isinstance(snapshot, MetricsSnapshot):
        return MetricsResponse(
            uptime_seconds=0.0,
            captured_at=datetime.now(timezone.utc),
            metrics=[],
        )

    metrics = []
    for name, metric_data in snapshot.metrics.items():
        if isinstance(metric_data, dict):
            metrics.append(
                MetricItem(
                    name=name,
                    description=metric_data.get("description", ""),
                    value=metric_data.get("value", 0),
                )
            )
        else:
            metrics.append(MetricItem(name=name, value=metric_data))

    return MetricsResponse(
        uptime_seconds=snapshot.uptime_seconds,
        captured_at=snapshot.captured_at,
        metrics=metrics,
    )

def _build_alert_response(alert) -> AlertResponse:
    """Build an AlertResponse from an Alert domain object."""
    from app.models.alert import Alert

    if not isinstance(alert, Alert):
        # Fallback for unexpected types
        return AlertResponse(
            alert_id="unknown",
            title="Unknown",
            description="Invalid alert object",
            severity="INFO",
            lifecycle_state="OPEN",
            source="unknown",
            created_at="",
        )

    return AlertResponse(
        alert_id=str(alert.alert_id),
        title=alert.title,
        description=alert.description,
        severity=alert.severity.name if hasattr(alert.severity, "name") else str(alert.severity),
        priority=alert.priority.value if alert.priority else None,
        lifecycle_state=alert.lifecycle_state.value if hasattr(alert.lifecycle_state, "value") else str(alert.lifecycle_state),
        source=alert.source,
        created_at=alert.created_at.isoformat(),
        tags=list(alert.tags),
        metadata=dict(alert.metadata),
        schema_version=alert.schema_version,
        assessment_id=str(alert.assessment_id) if alert.assessment_id else None,
        detector_confidence=alert.detector_confidence,
        contextual_confidence=alert.contextual_confidence,
        contextual_explanation=alert.contextual_explanation,
        supporting_evidence=list(alert.supporting_evidence),
        contradictory_evidence=list(alert.contradictory_evidence),
        investigation_pivots=list(alert.investigation_pivots),
        entity_context=dict(alert.entity_context) if alert.entity_context else None,
        incident_id=str(alert.incident_id) if alert.incident_id else None,
    )


# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------

@router.get("/health", summary="System health check", response_model=HealthResponse)
async def health_check() -> HealthResponse:
    """Return system health status.

    Exposes existing HealthService without duplicating health logic.
    Returns structured status without leaking internal details.
    """
    try:
        from app.services.health_service import HealthService
        from app.dependency_injection.container import ServiceContainer

        container = ServiceContainer.get_instance()
        if container.is_registered(HealthService):
            health_service = container.resolve(HealthService)
            status = health_service.check_health()
            return _build_health_response(status)
        else:
            # Service not registered (e.g., application not started)
            return JSONResponse(
                content={
                    "status": "unhealthy",
                    "version": "unknown",
                    "uptime_seconds": 0.0,
                    "checked_at": "",
                    "components": [],
                },
                status_code=503,
            )
    except Exception as exc:
        logger.warning("Health check failed: %s", exc)
        return JSONResponse(
            content={
                "status": "unhealthy",
                "version": "unknown",
                "uptime_seconds": 0.0,
                "checked_at": "",
                "components": [],
            },
            status_code=503,
        )


# ---------------------------------------------------------------------------
# Operational Health endpoint (no prefix)
# ---------------------------------------------------------------------------

@operational_router.get("/health", summary="Operational health check")
async def operational_health_check() -> JSONResponse:
    """Return system health status at operational root path.

    Provides operational compatibility endpoint without API version prefix.
    """
    try:
        from app.services.health_service import HealthService
        from app.dependency_injection.container import ServiceContainer

        container = ServiceContainer.get_instance()
        if container.is_registered(HealthService):
            health_service = container.resolve(HealthService)
            status = health_service.check_health()
            response = _build_health_response(status)
            return JSONResponse(content=response.model_dump(mode='json'), status_code=200)
        else:
            return JSONResponse(
                content={
                    "status": "unhealthy",
                    "version": "unknown",
                    "uptime_seconds": 0.0,
                    "checked_at": "",
                    "components": [],
                },
                status_code=503,
            )
    except Exception as exc:
        logger.warning("Operational health check failed: %s", exc)
        return JSONResponse(
            content={
                "status": "unhealthy",
                "version": "unknown",
                "uptime_seconds": 0.0,
                "checked_at": "",
                "components": [],
            },
            status_code=503,
        )


# ---------------------------------------------------------------------------
# Metrics endpoint
# ---------------------------------------------------------------------------

@router.get("/metrics", summary="Application metrics snapshot", response_model=MetricsResponse)
async def get_metrics() -> MetricsResponse:
    """Return metrics snapshot from MetricsCollector.

    Preserves existing bounded metrics behavior.
    No new metrics engine is created.
    """
    try:
        from app.metrics.collector import MetricsCollector
        from app.dependency_injection.container import ServiceContainer

        container = ServiceContainer.get_instance()
        if container.is_registered(MetricsCollector):
            metrics_collector = container.resolve(MetricsCollector)
            snapshot = metrics_collector.snapshot()
            return _build_metrics_response(snapshot)
        else:
            return JSONResponse(
                content={
                    "uptime_seconds": 0.0,
                    "captured_at": "",
                    "metrics": [],
                },
                status_code=503,
            )
    except Exception as exc:
        logger.warning("Metrics collection failed: %s", exc)
        return JSONResponse(
            content={
                "uptime_seconds": 0.0,
                "captured_at": "",
                "metrics": [],
            },
            status_code=503,
        )


# ---------------------------------------------------------------------------
# Alerts endpoint
# ---------------------------------------------------------------------------

@router.get("/alerts", summary="Search alerts", response_model=AlertSearchResponse)
async def search_alerts(
    limit: int = Query(20, ge=1, le=100, description="Maximum number of alerts to return. Bounded to [1, 100]."),
    min_priority: str | None = Query(None, description="Keep alerts with priority >= this value."),
    min_severity: str | None = Query(None, description="Keep alerts with severity >= this value."),
    rule_id: str | None = Query(None, max_length=128, description="Keep alerts whose metadata contains this rule_id."),
    host: str | None = Query(None, max_length=256, description="Keep alerts whose entity_context.host matches."),
    lifecycle_state: str | None = Query(None, description="Keep alerts with this lifecycle state."),
    entity_key: str | None = Query(None, max_length=256, description="Keep alerts whose canonical entity key matches."),
    incident_id: str | None = Query(None, max_length=36, description="Keep alerts whose incident_id matches (as string)."),
) -> AlertSearchResponse:
    """Search alerts using existing AlertSearchService.

    Exposes the existing AlertSearchService.search() with bounded parameters.
    Only supports filters already implemented in the backend.
    """
    # Parse enum values with validation
    parsed_priority = None
    if min_priority is not None:
        try:
            parsed_priority = AlertPriority.from_string(min_priority)
        except ValueError:
            valid = ", ".join(m.value for m in AlertPriority)
            return JSONResponse(
                content={"detail": f"Invalid min_priority. Valid values: {valid}"},
                status_code=422,
            )

    parsed_severity = None
    if min_severity is not None:
        try:
            parsed_severity = Severity.from_string(min_severity)
        except ValueError:
            valid = ", ".join(m.name for m in Severity)
            return JSONResponse(
                content={"detail": f"Invalid min_severity. Valid values: {valid}"},
                status_code=422,
            )

    parsed_lifecycle = None
    if lifecycle_state is not None:
        try:
            parsed_lifecycle = AlertLifecycleState.from_string(lifecycle_state)
        except ValueError:
            valid = ", ".join(m.value for m in AlertLifecycleState)
            return JSONResponse(
                content={"detail": f"Invalid lifecycle_state. Valid values: {valid}"},
                status_code=422,
            )

    # Validate string lengths
    if rule_id is not None and len(rule_id) > 128:
        return JSONResponse(
            content={"detail": "rule_id must be at most 128 characters"},
            status_code=422,
        )
    if host is not None and len(host) > 256:
        return JSONResponse(
            content={"detail": "host must be at most 256 characters"},
            status_code=422,
        )
    if entity_key is not None and len(entity_key) > 256:
        return JSONResponse(
            content={"detail": "entity_key must be at most 256 characters"},
            status_code=422,
        )
    if incident_id is not None and len(incident_id) > 36:
        return JSONResponse(
            content={"detail": "incident_id must be at most 36 characters"},
            status_code=422,
        )

    # Validate UUID format for incident_id if provided
    if incident_id is not None:
        import uuid
        try:
            uuid.UUID(incident_id)
        except ValueError:
            return JSONResponse(
                content={"detail": "Invalid incident_id format. Expected UUID."},
                status_code=422,
            )

    try:
        from app.services.alert_search_service import AlertSearchService
        from app.dependency_injection.container import ServiceContainer

        container = ServiceContainer.get_instance()
        if not container.is_registered(AlertSearchService):
            return JSONResponse(
                content={"detail": "Alert search service not available"},
                status_code=503,
            )

        search_service = container.resolve(AlertSearchService)
        result = search_service.search(
            limit=limit,
            min_priority=parsed_priority,
            min_severity=parsed_severity,
            rule_id=rule_id,
            host=host,
            lifecycle_state=parsed_lifecycle,
            entity_key=entity_key,
            incident_id=incident_id,
        )

        alerts = [_build_alert_response(alert) for alert in result.alerts]

        return AlertSearchResponse(
            alerts=alerts,
            status=result.status.value if hasattr(result.status, "value") else str(result.status),
            reason=result.reason,
            total_count=len(alerts),
        )

    except ValueError as exc:
        logger.debug("Alert search validation error: %s", exc)
        return JSONResponse(
            content={"detail": str(exc)},
            status_code=400,
        )
    except Exception as exc:
        logger.warning("Alert search failed: %s", exc)
        return JSONResponse(
            content={"detail": "Internal server error"},
            status_code=500,
        )
