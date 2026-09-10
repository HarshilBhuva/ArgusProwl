"""API response models.

Defines explicit Pydantic response schemas for the HTTP API layer.
These models control what fields are exposed to clients and prevent
leaking internal service state.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class HealthComponent(BaseModel):
    """Health status for a single subsystem component."""

    name: str = Field(..., description="Component identifier (e.g. 'config', 'logging').")
    status: str = Field(..., description="Health state: 'healthy', 'degraded', or 'unhealthy'.")
    message: str = Field(default="", description="Optional human-readable detail.")


class HealthResponse(BaseModel):
    """Aggregated health status of the entire platform."""

    status: str = Field(..., description="Roll-up health state.")
    version: str = Field(..., description="Application version string.")
    uptime_seconds: float = Field(..., description="Seconds since application start.")
    checked_at: datetime = Field(..., description="UTC timestamp of this health check.")
    components: list[HealthComponent] = Field(default_factory=list, description="Per-component health details.")


class MetricItem(BaseModel):
    """A single metric value from the metrics snapshot."""

    name: str = Field(..., description="Metric name.")
    description: str = Field(default="", description="Metric description.")
    value: Any = Field(..., description="Current metric value.")


class MetricsResponse(BaseModel):
    """Metrics snapshot from the MetricsCollector."""

    uptime_seconds: float = Field(..., description="Seconds since application start.")
    captured_at: datetime = Field(..., description="UTC timestamp of this snapshot.")
    metrics: list[MetricItem] = Field(default_factory=list, description="List of metric values.")


class AlertResponse(BaseModel):
    """Serialized alert for API response."""

    alert_id: str = Field(..., description="Unique identifier for this alert.")
    title: str = Field(..., description="Short human-readable summary.")
    description: str = Field(..., description="Detailed explanation of the alert.")
    severity: str = Field(..., description="Assessed severity level.")
    priority: str | None = Field(default=None, description="Operational priority derived from severity.")
    lifecycle_state: str = Field(..., description="Current lifecycle state.")
    source: str = Field(..., description="Identifier of the component that generated this alert.")
    created_at: str = Field(..., description="UTC timestamp of alert creation (ISO 8601).")
    tags: list[str] = Field(default_factory=list, description="Classification tags.")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Additional key-value context.")
    schema_version: int = Field(..., description="Alert schema version.")
    assessment_id: str | None = Field(default=None, description="UUID of the ContextualAssessment.")
    detector_confidence: float | None = Field(default=None, description="Original detector confidence.")
    contextual_confidence: float | None = Field(default=None, description="Final confidence from contextual assessment.")
    contextual_explanation: str = Field(default="", description="Analyst-facing explanation of contextual adjustments.")
    supporting_evidence: list[dict[str, Any]] = Field(default_factory=list, description="Structured evidence that increased suspicion.")
    contradictory_evidence: list[dict[str, Any]] = Field(default_factory=list, description="Structured evidence that decreased suspicion.")
    investigation_pivots: list[str] = Field(default_factory=list, description="Recommended next investigation steps.")
    entity_context: dict[str, Any] | None = Field(default=None, description="Serialized entity attribution.")
    incident_id: str | None = Field(default=None, description="Associated incident ID.")


class AlertSearchResponse(BaseModel):
    """Response for alert search endpoint."""

    alerts: list[AlertResponse] = Field(default_factory=list, description="List of matching alerts.")
    status: str = Field(..., description="Search status: 'AVAILABLE' or 'DEGRADED'.")
    reason: str | None = Field(default=None, description="Optional explanation for DEGRADED status.")
    total_count: int = Field(..., description="Total number of alerts returned.")


class ErrorResponse(BaseModel):
    """Standardized error response."""

    detail: str = Field(..., description="Human-readable error description.")
    status_code: int = Field(..., description="HTTP status code.")


class ValidationErrorResponse(BaseModel):
    """Response for validation errors (422)."""

    detail: list[dict[str, Any]] = Field(..., description="List of validation errors.")
    status_code: int = Field(..., description="HTTP status code.")


class LifecycleActionResponse(BaseModel):
    """Response for lifecycle action endpoints."""

    alert_id: str = Field(..., description="The alert ID that was updated.")
    previous_state: str = Field(..., description="The lifecycle state before the action.")
    current_state: str = Field(..., description="The lifecycle state after the action.")
