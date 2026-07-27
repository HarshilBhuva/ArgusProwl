"""Event dispatcher.

Dispatches published events to registered subscribers synchronously or asynchronously.
"""

import threading
from collections import defaultdict
from typing import TYPE_CHECKING

from app.constants.log_names import LogName
from app.events.event_base import InternalEvent
from app.logging.logger_factory import LoggerFactory

if TYPE_CHECKING:
    from app.interfaces.event_subscriber import EventSubscriber


class EventDispatcher:
    """Dispatches events to matching subscribers with exception isolation."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[EventSubscriber]] = defaultdict(list)
        self._global_subscribers: list[EventSubscriber] = []
        self._lock = threading.RLock()
        self._logger = LoggerFactory.get_logger(LogName.EVENTS)

    def subscribe(self, event_type: str, subscriber: "EventSubscriber") -> None:
        """Subscribe a subscriber to a specific event type.

        Args:
            event_type: Event type string to listen for.
            subscriber: Implementation of EventSubscriber.
        """
        with self._lock:
            if subscriber not in self._subscribers[event_type]:
                self._subscribers[event_type].append(subscriber)
                self._logger.debug(
                    "Subscriber '%s' registered for event_type '%s'",
                    subscriber.subscriber_name,
                    event_type,
                )

    def subscribe_all(self, subscriber: "EventSubscriber") -> None:
        """Subscribe a subscriber to all event types.

        Args:
            subscriber: Subscriber instance.
        """
        with self._lock:
            if subscriber not in self._global_subscribers:
                self._global_subscribers.append(subscriber)
                self._logger.debug(
                    "Global subscriber '%s' registered", subscriber.subscriber_name
                )

    def unsubscribe(self, event_type: str, subscriber: "EventSubscriber") -> bool:
        """Unsubscribe a subscriber from an event type.

        Args:
            event_type: Target event type string.
            subscriber: Target subscriber instance.

        Returns:
            True if removed, False if not found.
        """
        with self._lock:
            if event_type in self._subscribers and subscriber in self._subscribers[event_type]:
                self._subscribers[event_type].remove(subscriber)
                return True
            return False

    def dispatch(self, event: InternalEvent) -> int:
        """Synchronously dispatch an event to all interested subscribers.

        Subscribers are called with error isolation so one failing subscriber
        does not prevent others from receiving the event.

        Args:
            event: Event to dispatch.

        Returns:
            Count of subscribers that were invoked.
        """
        with self._lock:
            target_subs = list(self._subscribers.get(str(event.event_type), []))
            global_subs = list(self._global_subscribers)

        all_subs = target_subs + [s for s in global_subs if s not in target_subs]
        invoked_count = 0

        for sub in all_subs:
            try:
                sub.handle(event)
                invoked_count += 1
            except Exception as exc:
                self._logger.error(
                    "Error in subscriber '%s' handling event '%s': %s",
                    sub.subscriber_name,
                    event.event_type,
                    exc,
                    exc_info=True,
                )

        return invoked_count

    def clear(self) -> None:
        """Remove all subscribers."""
        with self._lock:
            self._subscribers.clear()
            self._global_subscribers.clear()
