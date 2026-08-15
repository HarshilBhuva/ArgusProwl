"""Safe, side-effect-free parser for standard Windows Event Log XML."""

from datetime import UTC, datetime
from xml.etree import ElementTree as ET

from app.collectors.windows_event_log.events import WindowsEventRawRecord
from app.exceptions.exceptions import ParserError
from app.interfaces.parser import Parser
from app.models.normalized_event import NormalizedEvent

EVENT_TYPES = {
    4624: "authentication_success",
    4625: "authentication_failure",
    4648: "explicit_credential_logon",
    4672: "privilege_assignment",
    4688: "process_create",
    4697: "service_install",
    4720: "account_create",
    4728: "group_membership_change",
    4732: "group_membership_change",
    4756: "group_membership_change",
    1102: "audit_log_cleared",
}
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class WindowsEventParser(Parser):
    """Maps namespaced Event/System/EventData XML to NormalizedEvent."""

    def can_parse(self, raw_data: str) -> bool:
        return isinstance(raw_data, str) and raw_data.lstrip().startswith("<Event")

    def parse(self, raw_data: str | WindowsEventRawRecord) -> NormalizedEvent:
        record = (
            raw_data
            if isinstance(raw_data, WindowsEventRawRecord)
            else WindowsEventRawRecord(raw_data, "Security")
        )
        try:
            root = ET.fromstring(record.xml)
        except ET.ParseError as exc:
            raise ParserError("Malformed Windows Event Log XML") from exc
        system = root.find(f"{_NS}System")
        if system is None:
            raise ParserError("Windows Event XML has no System element")
        event_id = self._integer(self._text(system.find(f"{_NS}EventID")))
        if event_id is None:
            raise ParserError("Windows Event XML has invalid EventID")
        fields = {
            node.get("Name", ""): self._text(node) or ""
            for node in root.findall(f"{_NS}EventData/{_NS}Data")
        }
        channel = self._text(system.find(f"{_NS}Channel")) or record.channel
        provider = (
            system.find(f"{_NS}Provider").get("Name")
            if system.find(f"{_NS}Provider") is not None
            else None
        )
        record_id = (
            self._integer(self._text(system.find(f"{_NS}EventRecordID"))) or record.record_id
        )
        try:
            return NormalizedEvent(
                source_type="windows_event_log",
                event_type=EVENT_TYPES.get(event_id, "windows_unknown"),
                timestamp=self._timestamp(system.find(f"{_NS}TimeCreated")),
                hostname=self._empty(self._text(system.find(f"{_NS}Computer"))),
                username=self._empty(fields.get("SubjectUserName")),
                process_name=self._empty(fields.get("NewProcessName") or fields.get("ProcessName")),
                command_line=self._empty(fields.get("CommandLine")),
                src_ip=self._ip(fields.get("IpAddress")),
                src_port=self._port(fields.get("IpPort")),
                raw_event=record.xml,
                metadata={
                    **record.metadata,
                    "channel": channel,
                    "provider": provider,
                    "collector": record.collector,
                },
                attributes={**fields, "windows_event_id": event_id, "event_record_id": record_id},
            )
        except ValueError as exc:
            raise ParserError("Invalid Windows Event Log field", {"event_id": event_id}) from exc

    @staticmethod
    def _text(element: ET.Element | None) -> str | None:
        return element.text.strip() if element is not None and element.text else None

    @staticmethod
    def _empty(value: str | None) -> str | None:
        return value if value and value not in {"-", "<unknown>"} else None

    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        value = cls._empty(value)
        return None if value in {None, "-", "::", "0.0.0.0"} else value

    @staticmethod
    def _port(value: str | None) -> int | None:
        return int(value) if value and value not in {"-", "0"} else None

    @staticmethod
    def _integer(value: str | None) -> int | None:
        return int(value) if value and value.isdigit() else None

    @staticmethod
    def _timestamp(element: ET.Element | None) -> datetime:
        value = element.get("SystemTime") if element is not None else None
        if not value:
            return datetime.now(UTC)
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(UTC)
        except ValueError as exc:
            raise ParserError("Windows Event XML has invalid timestamp") from exc
