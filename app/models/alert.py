"""Alert data model.

Represents a security alert produced by the detection pipeline.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.constants.severity import Severity


@dataclass(frozen=True, slots=True)
class Alert:
    """An immutable security alert.

    Attributes:
        alert_id: Unique identifier for this alert.
        title: Short human-readable summary.
        description: Detailed explanation of the alert.
        severity: The assessed severity level.
        source: Identifier of the component that generated this alert.
        created_at: UTC timestamp of alert creation.
        tags: Arbitrary classification tags.
        metadata: Additional key-value context.
    """

    title: str
    description: str
    severity: Severity
    source: str
    alert_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    tags: tuple[str, ...] = ()
    metadata: dict[str, object] = field(default_factory=dict)
    schema_version: int = 1

    def __post_init__(self) -> None:
        """Validate required fields after construction."""
        if not self.title.strip():
            raise ValueError("Alert title must not be empty.")
        if not self.source.strip():
            raise ValueError("Alert source must not be empty.")
        if self.schema_version < 1:
            raise ValueError("Alert schema_version must be positive.")
