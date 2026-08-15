"""Deterministic parser for exported Sysmon Windows Event XML."""

from datetime import UTC, datetime
from xml.etree import ElementTree as ET

from app.collectors.sysmon.events import SysmonRawRecord
from app.exceptions.exceptions import ParserError
from app.interfaces.parser import Parser
from app.models.normalized_event import NormalizedEvent

EVENT_TYPES = {1: "process_create", 3: "network_connection", 7: "image_loaded", 8: "remote_thread", 10: "process_access", 11: "file_create", 12: "registry_create", 13: "registry_set", 14: "registry_rename", 22: "dns_query"}
SUPPORTED_EVENT_IDS = frozenset(EVENT_TYPES)
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


class SysmonParser(Parser):
    """Maps Sysmon's System/EventData XML to source-neutral NormalizedEvent."""

    def can_parse(self, raw_data: str) -> bool:
        return isinstance(raw_data, str) and raw_data.lstrip().startswith("<Event")

    def parse(self, raw_data: str | SysmonRawRecord) -> NormalizedEvent:
        record = raw_data if isinstance(raw_data, SysmonRawRecord) else SysmonRawRecord(raw_data)
        try:
            root = ET.fromstring(record.xml)
        except ET.ParseError as exc:
            raise ParserError("Malformed Sysmon XML") from exc
        system = root.find(f"{_NS}System")
        if system is None:
            raise ParserError("Sysmon XML has no System element")
        event_id_text = self._text(system.find(f"{_NS}EventID"))
        try:
            event_id = int(event_id_text)
        except (TypeError, ValueError) as exc:
            raise ParserError("Sysmon XML has invalid EventID") from exc
        fields = {element.get("Name", ""): self._text(element) or "" for element in root.findall(f"{_NS}EventData/{_NS}Data")}
        hostname = self._text(system.find(f"{_NS}Computer"))
        timestamp = self._timestamp(system.find(f"{_NS}TimeCreated"))
        record_id = self._integer(self._text(system.find(f"{_NS}EventRecordID"))) or record.record_id
        try:
            return NormalizedEvent(
                source_type="sysmon", event_type=EVENT_TYPES.get(event_id, "sysmon_unknown"), timestamp=timestamp,
                hostname=hostname or None, username=self._empty(fields.get("User")),
                process_name=self._empty(fields.get("Image")), command_line=self._empty(fields.get("CommandLine")),
                src_ip=self._ip(fields.get("SourceIp")), src_port=self._port(fields.get("SourcePort")),
                dst_ip=self._ip(fields.get("DestinationIp")), dst_port=self._port(fields.get("DestinationPort")),
                protocol=self._empty(fields.get("Protocol")), raw_event=record.xml,
                metadata={"collector": record.collector, "bookmark": record.bookmark},
                attributes={**fields, "sysmon_event_id": event_id, "event_record_id": record_id},
            )
        except ValueError as exc:
            raise ParserError("Invalid Sysmon event field", {"event_id": event_id}) from exc

    @staticmethod
    def _text(element: ET.Element | None) -> str | None:
        return element.text.strip() if element is not None and element.text else None

    @staticmethod
    def _empty(value: str | None) -> str | None:
        return value if value and value not in {"-", "<unknown>"} else None

    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        value = cls._empty(value)
        return None if value in {None, "::", "0.0.0.0", "-"} else value

    @staticmethod
    def _port(value: str | None) -> int | None:
        if not value or value in {"-", "0"}:
            return None
        return int(value)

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
            raise ParserError("Sysmon XML has invalid timestamp") from exc
