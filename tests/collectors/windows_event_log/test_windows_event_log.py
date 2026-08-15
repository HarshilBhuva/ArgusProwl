"""Linux-safe coverage for standard Windows Event Log collection."""

from datetime import UTC, datetime
from pathlib import Path
from threading import Thread

import pytest

from app.collectors.state import CollectorState
from app.collectors.windows_event_log import (
    ReplayWindowsEventSource,
    WindowsEventBookmarkStore,
    WindowsEventCollector,
    WindowsEventParser,
    WindowsEventRawRecord,
)
from app.collectors.windows_event_log.config import WindowsEventCollectorConfig
from app.collectors.windows_event_log.events import StaleWindowsBookmarkError, WindowsEventSource
from app.exceptions.exceptions import ParserError


def _xml(
    event_id: int, record_id: int = 1, data: dict[str, str] | None = None, *, version: int = 0
) -> str:
    payload = "".join(f'<Data Name="{key}">{value}</Data>' for key, value in (data or {}).items())
    return f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
 <System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID Version="{version}">{event_id}</EventID>
 <EventRecordID>{record_id}</EventRecordID><TimeCreated SystemTime="2026-01-02T03:04:05.000Z"/>
 <Channel>Security</Channel><Computer>HOST01</Computer></System><EventData>{payload}</EventData></Event>'''


@pytest.mark.parametrize(
    ("event_id", "event_type"),
    [
        (4624, "authentication_success"),
        (4625, "authentication_failure"),
        (4648, "explicit_credential_logon"),
        (4672, "privilege_assignment"),
        (4688, "process_create"),
        (4697, "service_install"),
        (4720, "account_create"),
        (4728, "group_membership_change"),
        (4732, "group_membership_change"),
        (4756, "group_membership_change"),
        (1102, "audit_log_cleared"),
    ],
)
def test_parser_maps_supported_event_ids(event_id: int, event_type: str) -> None:
    event = WindowsEventParser().parse(
        WindowsEventRawRecord(
            _xml(event_id, data={"SubjectUserName": "alice", "Unicode": "Δ"}),
            "Security",
            20,
            metadata={"source": "fixture"},
        )
    )
    assert event.source_type == "windows_event_log" and event.event_type == event_type
    assert event.timestamp == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
    assert event.hostname == "HOST01" and event.username == "alice"
    assert event.attributes["windows_event_id"] == event_id and event.attributes["Unicode"] == "Δ"
    assert (
        event.metadata["source"] == "fixture"
        and event.metadata["provider"] == "Microsoft-Windows-Security-Auditing"
    )


def test_parser_normalizes_authentication_and_process_fields() -> None:
    parser = WindowsEventParser()
    authentication = parser.parse(
        _xml(
            4624,
            data={
                "SubjectUserName": "SYSTEM",
                "TargetUserName": "alice",
                "LogonType": "3",
                "AuthenticationPackageName": "Negotiate",
                "WorkstationName": "WORKSTATION",
                "IpAddress": "10.2.3.4",
                "IpPort": "51515",
                "ProcessName": "lsass.exe",
            },
        )
    )
    assert (
        authentication.username == "SYSTEM"
        and authentication.src_ip == "10.2.3.4"
        and authentication.src_port == 51515
    )
    assert (
        authentication.process_name == "lsass.exe"
        and authentication.attributes["TargetUserName"] == "alice"
    )
    process = parser.parse(
        _xml(
            4688,
            data={
                "SubjectUserName": "alice",
                "NewProcessName": r"C:\\Windows\\cmd.exe",
                "CreatorProcessName": r"C:\\Windows\\explorer.exe",
                "CommandLine": "cmd /c whoami",
            },
        )
    )
    assert process.username == "alice" and process.process_name == r"C:\\Windows\\cmd.exe"
    assert (
        process.command_line == "cmd /c whoami"
        and process.attributes["CreatorProcessName"] == r"C:\\Windows\\explorer.exe"
    )


def test_parser_handles_unknown_optional_and_invalid_records() -> None:
    parser = WindowsEventParser()
    event = parser.parse(_xml(9999, data={"IpAddress": "-", "IpPort": "0", "Extra": ""}, version=2))
    assert event.event_type == "windows_unknown" and event.src_ip is None and event.src_port is None
    assert event.attributes["Extra"] == ""
    with pytest.raises(ParserError):
        parser.parse("<Event>")
    with pytest.raises(ParserError):
        parser.parse('<Event xmlns="urn:invalid"><System/></Event>')
    with pytest.raises(ParserError):
        parser.parse(_xml(4624, data={"IpPort": "invalid"}))


def test_bookmarks_are_atomic_and_per_channel(tmp_path: Path) -> None:
    path = tmp_path / "windows-bookmarks.json"
    store = WindowsEventBookmarkStore(path)
    assert store.load("Security") is None
    store.save("Security", 42)
    store.save("System", 9)
    restarted = WindowsEventBookmarkStore(path)
    assert restarted.load("Security") == 42 and restarted.load("System") == 9
    restarted.clear("Security")
    assert restarted.load("Security") is None and restarted.load("System") == 9


def test_config_rejects_unsafe_channels_and_invalid_values() -> None:
    with pytest.raises(ValueError):
        WindowsEventCollectorConfig(channels=("Security;whoami",)).validate()
    with pytest.raises(ValueError):
        WindowsEventCollectorConfig(channels=(" ",)).validate()
    with pytest.raises(ValueError):
        WindowsEventCollectorConfig(batch_size=True).validate()


def test_collector_lifecycle_replay_checkpoint_and_dead_letters(tmp_path: Path) -> None:
    records = [
        WindowsEventRawRecord(_xml(4625, 7), "Security", 7),
        WindowsEventRawRecord("<Event>", "Security", 8),
        WindowsEventRawRecord(_xml(9999, 9), "Security", 9),
    ]
    collector = WindowsEventCollector(source=ReplayWindowsEventSource(records))
    collector.initialize(
        {"bookmark_path": str(tmp_path / "checkpoint.json"), "polling_interval": 0.001}
    )
    collector.start()
    iterator = collector.collect()
    assert next(iterator).event_type == "authentication_failure"
    assert next(iterator).event_type == "windows_unknown"
    assert collector.bookmark("Security") == 9 and collector.windows_unknown_events.get_value() == 1
    assert collector.windows_events_dead_lettered.get_value() == 1
    status = collector.status()["windows_event_log"]
    assert status["bookmarks"] == {"Security": 9} and status["last_event_time"] is not None
    collector.pause()
    assert collector.state == CollectorState.PAUSED
    collector.resume()
    collector.stop()
    assert collector.state == CollectorState.STOPPED and len(collector.dead_letters) == 1


class _StaleThenReplaySource(WindowsEventSource):
    def __init__(self, record: WindowsEventRawRecord) -> None:
        self.record, self.stale = record, True

    def open(self) -> None:
        pass

    def close(self) -> None:
        pass

    def read(self, channel: str, after_record_id: int | None, limit: int):
        if self.stale:
            self.stale = False
            raise StaleWindowsBookmarkError("retention")
        return (self.record,)


def test_collector_recovers_from_a_stale_bookmark(tmp_path: Path) -> None:
    path = tmp_path / "checkpoint.json"
    WindowsEventBookmarkStore(path).save("Security", 3)
    collector = WindowsEventCollector(
        source=_StaleThenReplaySource(WindowsEventRawRecord(_xml(4624, 4), "Security", 4))
    )
    collector.initialize({"bookmark_path": str(path), "polling_interval": 0.001})
    collector.start()
    iterator = collector.collect()
    result: list[object] = []
    thread = Thread(target=lambda: result.append(next(iterator)), daemon=True)
    thread.start()
    thread.join(0.2)
    collector.stop()
    assert (
        result
        and collector.windows_reconnects.get_value() == 1
        and collector.bookmark("Security") == 4
    )
