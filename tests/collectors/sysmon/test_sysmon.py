from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.collectors.sysmon import (
    ReplaySysmonEventSource, SysmonBookmarkStore, SysmonCollector, SysmonParser,
    SysmonRawRecord,
)
from app.exceptions.exceptions import ParserError


def _xml(event_id: int, record_id: int = 1, data: dict[str, str] | None = None) -> str:
    values = data or {}
    payload = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in values.items())
    return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
 <System><EventID>{event_id}</EventID><EventRecordID>{record_id}</EventRecordID>
 <TimeCreated SystemTime="2026-01-02T03:04:05.000Z"/><Computer>HOST01</Computer></System>
 <EventData>{payload}</EventData></Event>'''


@pytest.mark.parametrize(("event_id", "event_type"), [
    (1, "process_create"), (3, "network_connection"), (7, "image_loaded"),
    (8, "remote_thread"), (10, "process_access"), (11, "file_create"),
    (12, "registry_create"), (13, "registry_set"), (14, "registry_rename"), (22, "dns_query"),
])
def test_parser_maps_supported_sysmon_events(event_id: int, event_type: str) -> None:
    event = SysmonParser().parse(_xml(event_id, data={
        "Image": r"C:\\Windows\\cmd.exe", "CommandLine": "cmd /c whoami", "User": "DOMAIN\\alice",
        "SourceIp": "10.0.0.1", "SourcePort": "1234", "DestinationIp": "10.0.0.2",
        "DestinationPort": "443", "Protocol": "tcp", "Unicode": "Δ",
    }))
    assert event.source_type == "sysmon" and event.event_type == event_type
    assert event.hostname == "HOST01" and event.src_ip == "10.0.0.1" and event.dst_port == 443
    assert event.attributes["sysmon_event_id"] == event_id and event.attributes["Unicode"] == "Δ"
    assert event.timestamp == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)


def test_parser_handles_unknown_missing_and_malformed_events() -> None:
    parser = SysmonParser()
    assert parser.parse(_xml(99)).event_type == "sysmon_unknown"
    assert parser.parse(_xml(1, data={"SourceIp": "-"})).src_ip is None
    with pytest.raises(ParserError):
        parser.parse("<Event>")
    with pytest.raises(ParserError):
        parser.parse(_xml(1, data={"SourcePort": "bad"}))


def test_bookmark_is_atomic_and_restart_safe(tmp_path: Path) -> None:
    path = tmp_path / "sysmon.json"
    store = SysmonBookmarkStore(path)
    assert store.load() is None
    store.save(42)
    assert SysmonBookmarkStore(path).load() == 42
    store.clear()
    assert store.load() is None


def test_collector_replays_parses_dead_letters_and_checkpoints(tmp_path: Path) -> None:
    records = [SysmonRawRecord(_xml(1, 7), 7), SysmonRawRecord("<Event>", 8)]
    collector = SysmonCollector(source=ReplaySysmonEventSource(records))
    collector.initialize({"bookmark_path": str(tmp_path / "checkpoint.json"), "polling_interval": .001})
    collector.start()
    iterator = collector.collect()
    event = next(iterator)
    assert event.event_type == "process_create" and collector.bookmark == 7
    next(iterator, None) if False else None
    # The malformed record is handled when the iterator advances, without
    # propagating a parser failure to the collector.
    import threading
    def advance() -> None:
        try:
            next(iterator)
        except StopIteration:
            pass
    thread = threading.Thread(target=advance, daemon=True)
    thread.start(); thread.join(.05)
    collector.stop()
    assert len(collector.dead_letters) == 1
    assert collector.sysmon_events_dead_lettered.get_value() == 1
