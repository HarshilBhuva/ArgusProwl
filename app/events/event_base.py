"""Internal event definitions.

Defines infrastructure-level event types and the baseline InternalEvent class.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4


class EventType(StrEnum):
    """Infrastructure event type enumeration."""

    SYSTEM_STARTUP = "system.startup"
    SYSTEM_SHUTDOWN = "system.shutdown"
    CONFIG_LOADED = "config.loaded"
    HEALTH_CHECK = "health.check"
    SERVICE_REGISTERED = "service.registered"
    ERROR_OCCURRED = "error.occurred"
    COLLECTOR_REGISTERED = "collector.registered"
    COLLECTOR_STARTED = "collector.started"
    COLLECTOR_STOPPED = "collector.stopped"
    COLLECTOR_PAUSED = "collector.paused"
    COLLECTOR_RESUMED = "collector.resumed"
    COLLECTOR_FAILED = "collector.failed"
    COLLECTOR_HEALTH_CHANGED = "collector.health_changed"


@dataclass(frozen=True, slots=True)
class InternalEvent:
    """Base dataclass for all internal platform events.

    Attributes:
        event_type: Classification string or EventType enum value.
        source: Component name originating the event.
        payload: Arbitrary data payload.
        event_id: Unique event UUID.
        timestamp: UTC timestamp.
    """

    event_type: str | EventType
    source: str
    payload: dict[str, Any] = field(default_factory=dict)
    priority: int = 100
    event_id: UUID = field(default_factory=uuid4)
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        """Validate event parameters."""
        if isinstance(self.event_type, EventType):
            object.__setattr__(self, "event_type", str(self.event_type))
        elif not isinstance(self.event_type, str) or not self.event_type.strip():
            raise ValueError("event_type must be a non-empty string or EventType member.")

        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("source must be a non-empty string.")
        if self.priority < 0:
            raise ValueError("priority must be non-negative.")
