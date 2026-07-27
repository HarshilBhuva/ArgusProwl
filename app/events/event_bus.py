"""Event bus facade.

Thread-safe event bus providing a high-level API over EventDispatcher.
"""

import threading
from typing import ClassVar

from app.events.event_base import InternalEvent
from app.events.event_dispatcher import EventDispatcher
from app.interfaces.event_subscriber import EventSubscriber


class EventBus:
    """Thread-safe event bus facade."""

    _instance: ClassVar["EventBus | None"] = None
    _lock: ClassVar[threading.Lock] = threading.Lock()

    def __init__(self, dispatcher: EventDispatcher | None = None) -> None:
        self._dispatcher = dispatcher or EventDispatcher()

    @classmethod
    def get_instance(cls) -> "EventBus":
        """Get singleton EventBus instance."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Reset singleton instance (for testing)."""
        with cls._lock:
            if cls._instance is not None:
                cls._instance._dispatcher.clear()
            cls._instance = None

    def publish(self, event: InternalEvent) -> int:
        """Publish an event to all subscribers.

        Args:
            event: Event to publish.

        Returns:
            Number of subscribers invoked.
        """
        return self._dispatcher.dispatch(event)

    def subscribe(self, event_type: str, subscriber: EventSubscriber) -> None:
        """Subscribe to an event type.

        Args:
            event_type: Event type string.
            subscriber: EventSubscriber instance.
        """
        self._dispatcher.subscribe(event_type, subscriber)

    def subscribe_all(self, subscriber: EventSubscriber) -> None:
        """Subscribe to all event types."""
        self._dispatcher.subscribe_all(subscriber)

    def unsubscribe(self, event_type: str, subscriber: EventSubscriber) -> bool:
        """Unsubscribe from an event type."""
        return self._dispatcher.unsubscribe(event_type, subscriber)

    def clear(self) -> None:
        """Clear all subscribers."""
        self._dispatcher.clear()
