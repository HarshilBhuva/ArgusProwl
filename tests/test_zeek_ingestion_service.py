"""Unit and integration tests for ZeekIngestionService."""

import time
from pathlib import Path

from app.events.event_base import InternalEvent
from app.events.event_bus import EventBus
from app.interfaces.event_subscriber import EventSubscriber
from app.models.normalized_event import NormalizedEvent
from app.services.zeek_conn_log_parser import ZeekConnLogParser
from app.services.zeek_ingestion_service import ZeekIngestionService
from app.services.zeek_log_source import ZeekLogSource


class MockEventSubscriber(EventSubscriber):
    """Test implementation of EventSubscriber for receiving events."""

    def __init__(self, name: str = "mock_subscriber") -> None:
        self._name = name
        self.received_events: list[InternalEvent] = []

    @property
    def subscriber_name(self) -> str:
        return self._name

    def handle(self, event: InternalEvent) -> None:
        self.received_events.append(event)


def test_ingestion_service_process_line() -> None:
    """Test process_line method synchronously."""
    bus = EventBus()
    subscriber = MockEventSubscriber()
    bus.subscribe("connection", subscriber)

    parser = ZeekConnLogParser()

    # Create dummy file path (not connected for process_line testing)
    source = ZeekLogSource("dummy.log")
    service = ZeekIngestionService(log_source=source, parser=parser, event_bus=bus)

    valid_line = (
        "1590000000.000\tC1234\t192.168.1.1\t5000\t10.0.0.1\t80\ttcp\t"
        "http\t1.0\t100\t200\tSF\t-\t-\t0\tSh\t2\t120\t2\t220\t-"
    )

    event = service.process_line(valid_line)
    assert event is not None
    assert len(subscriber.received_events) == 1
    rec = subscriber.received_events[0]
    assert isinstance(rec, NormalizedEvent)
    assert rec.attributes["uid"] == "C1234"
    assert service.metrics["events_processed"] == 1

    # Test processing invalid line
    invalid_line = "bad_line"
    res = service.process_line(invalid_line)
    assert res is None
    assert service.metrics["parse_failures"] == 1


def test_ingestion_service_background_thread(tmp_path: Path) -> None:
    """Test background thread execution reading from real temp log file."""
    log_file = tmp_path / "conn.log"
    log_file.write_text(
        "1590000000.000\tC101\t192.168.1.5\t12345\t10.0.0.1\t443\ttcp\t"
        "ssl\t0.5\t10\t20\tSF\t-\t-\t0\tSh\t1\t50\t1\t50\t-\n",
        encoding="utf-8",
    )

    bus = EventBus()
    subscriber = MockEventSubscriber()
    bus.subscribe("connection", subscriber)

    source = ZeekLogSource(log_path=log_file, poll_interval=0.02)
    parser = ZeekConnLogParser()
    service = ZeekIngestionService(log_source=source, parser=parser, event_bus=bus)

    service.start()
    assert service.is_running

    # Give background thread time to tail and process line
    time.sleep(0.1)

    # Append another line
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(
            "1590000001.000\tC102\t192.168.1.6\t12346\t10.0.0.1\t443\ttcp\t"
            "ssl\t0.5\t10\t20\tSF\t-\t-\t0\tSh\t1\t50\t1\t50\t-\n"
        )

    time.sleep(0.1)

    service.stop()
    assert not service.is_running
    assert len(subscriber.received_events) >= 2
    rec1 = subscriber.received_events[0]
    rec2 = subscriber.received_events[1]
    assert isinstance(rec1, NormalizedEvent)
    assert isinstance(rec2, NormalizedEvent)
    assert rec1.attributes["uid"] == "C101"
    assert rec2.attributes["uid"] == "C102"
