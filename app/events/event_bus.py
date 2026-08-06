"""Event bus facade.

Thread-safe event bus providing a high-level API over EventDispatcher.
"""

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import ClassVar

from app.events.event_base import InternalEvent
from app.events.event_dispatcher import EventDispatcher
from app.interfaces.event_subscriber import EventSubscriber


class EventBus:
    """Thread-safe event bus facade."""

    _instance: ClassVar["EventBus | None"] = None
    _lock: ClassVar[threading.Lock] = threading.Lock()

    def __init__(self, dispatcher: EventDispatcher | None = None, *, async_dispatch: bool = False, worker_count: int = 1) -> None:
        self._dispatcher = dispatcher or EventDispatcher()
        self._executor = ThreadPoolExecutor(max_workers=worker_count, thread_name_prefix="th-event") if async_dispatch else None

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
                cls._instance.close()
            cls._instance = None

    def publish(self, event: InternalEvent) -> int:
        """Publish an event to all subscribers.

        Args:
            event: Event to publish.

        Returns:
            Number of subscribers invoked.
        """
        return self._dispatcher.dispatch(event)

    def publish_async(self, event: InternalEvent):
        """Schedule dispatch without forcing callers to adopt async IO yet."""
        if self._executor is None:
            return None
        return self._executor.submit(self._dispatcher.dispatch, event)

    def close(self) -> None:
        if self._executor is not None:
            self._executor.shutdown(wait=True, cancel_futures=False)
            self._executor = None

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
