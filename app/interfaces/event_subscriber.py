"""Event subscriber interface.

Defines the contract for components that react to internal
platform events published via the event bus.
"""

from abc import ABC, abstractmethod

from app.events.event_base import InternalEvent


class EventSubscriber(ABC):
    """Abstract event subscriber.

    Implementations handle specific event types by registering
    with the :class:`~app.events.event_bus.EventBus`.
    """

    @abstractmethod
    def handle(self, event: InternalEvent) -> None:
        """Process a received event.

        Args:
            event: The event published by the event bus.

        Raises:
            EventError: If processing fails.
        """

    @property
    @abstractmethod
    def subscriber_name(self) -> str:
        """Unique name for this subscriber, used in logging and diagnostics."""
