"""Tests for event system."""

from app.events.event_base import EventType, InternalEvent
from app.events.event_bus import EventBus
from app.events.event_dispatcher import EventDispatcher
from app.interfaces.event_subscriber import EventSubscriber


class DummySubscriber(EventSubscriber):

    def __init__(self, name: str = "dummy") -> None:
        self._name = name
        self.events_received: list[InternalEvent] = []

    def handle(self, event: InternalEvent) -> None:
        self.events_received.append(event)

    @property
    def subscriber_name(self) -> str:
        return self._name


def test_event_dispatcher():
    dispatcher = EventDispatcher()
    sub = DummySubscriber()
    dispatcher.subscribe(str(EventType.SYSTEM_STARTUP), sub)

    evt = InternalEvent(event_type=EventType.SYSTEM_STARTUP, source="test")
    invoked = dispatcher.dispatch(evt)

    assert invoked == 1
    assert len(sub.events_received) == 1
    assert sub.events_received[0].source == "test"


def test_event_bus_singleton():
    bus = EventBus.get_instance()
    sub = DummySubscriber()
    bus.subscribe("custom.event", sub)

    evt = InternalEvent(event_type="custom.event", source="test")
    bus.publish(evt)

    assert len(sub.events_received) == 1
