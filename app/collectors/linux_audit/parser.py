"""Side-effect-free parser and normalizer for auditd text records."""

import re
import shlex
from datetime import UTC, datetime

from app.collectors.linux_audit.events import LinuxAuditRawRecord
from app.exceptions.exceptions import ParserError
from app.interfaces.parser import Parser
from app.models.normalized_event import NormalizedEvent

EVENT_TYPES = {
    "SYSCALL": "process_execution",
    "EXECVE": "process_execution",
    "USER_LOGIN": "authentication",
    "USER_START": "session_start",
    "USER_END": "session_end",
    "USER_ACCT": "account_activity",
    "USER_CMD": "command_activity",
    "USER_ROLE_CHANGE": "role_change",
    "USER_CHAUTHTOK": "credential_activity",
    "CRED_ACQ": "credential_acquisition",
    "CRED_REFR": "credential_refresh",
    "CRED_DISP": "credential_disposal",
}
_MESSAGE = re.compile(r"msg=audit\((?P<seconds>\d+(?:\.\d+)?):(?P<serial>\d+)\):")


class LinuxAuditParser(Parser):
    def can_parse(self, raw_data: str) -> bool:
        return isinstance(raw_data, str) and raw_data.lstrip().startswith("type=")

    def inspect(self, record: LinuxAuditRawRecord) -> tuple[str | None, str | None]:
        fields = self._fields(record.line)
        return fields.get("type"), self._serial(record.line)

    def parse(self, raw_data: str | LinuxAuditRawRecord) -> NormalizedEvent:
        record = (
            raw_data if isinstance(raw_data, LinuxAuditRawRecord) else LinuxAuditRawRecord(raw_data)
        )
        return self.parse_group((record,))

    def parse_group(self, records: tuple[LinuxAuditRawRecord, ...]) -> NormalizedEvent:
        if not records:
            raise ParserError("Linux audit record group is empty")
        parsed = [self._fields(record.line) for record in records]
        if not parsed[0].get("type"):
            raise ParserError("Linux audit record has no type")
        fields: dict[str, str] = {}
        arguments: dict[int, str] = {}
        types: list[str] = []
        serial = None
        for record, item in zip(records, parsed, strict=True):
            record_type = item.pop("type", None)
            if record_type:
                types.append(record_type)
            serial = serial or self._serial(record.line)
            for key, value in item.items():
                if key.startswith("a") and key[1:].isdigit() and record_type == "EXECVE":
                    arguments[int(key[1:])] = value
                elif key not in fields or not fields[key]:
                    fields[key] = value
        primary = next((value for value in types if value in EVENT_TYPES), types[0])
        command_line = " ".join(arguments[index] for index in sorted(arguments)) or fields.get(
            "cmd"
        )
        try:
            return NormalizedEvent(
                source_type="linux_audit",
                event_type=EVENT_TYPES.get(primary, "linux_audit_unknown"),
                timestamp=self._timestamp(records[0].line, records[0].collected_at),
                hostname=self._empty(fields.get("hostname") or fields.get("node")),
                username=self._empty(fields.get("acct") or fields.get("uid") or fields.get("auid")),
                process_name=self._empty(fields.get("exe") or fields.get("comm")),
                command_line=self._empty(command_line),
                src_ip=self._ip(fields.get("addr")),
                raw_event=[record.line for record in records],
                metadata={
                    "collector": records[0].source,
                    "audit_serial": serial,
                    **records[0].metadata,
                },
                attributes={
                    **fields,
                    "audit_record_type": primary,
                    "audit_record_types": tuple(types),
                    "audit_serial": serial,
                    "execve_arguments": {str(key): value for key, value in arguments.items()},
                    "audit_key": fields.get("key"),
                },
            )
        except ValueError as exc:
            raise ParserError("Invalid Linux audit field", {"record_type": primary}) from exc

    @staticmethod
    def _fields(line: str) -> dict[str, str]:
        if not isinstance(line, str) or not line.strip():
            raise ParserError("Linux audit record is empty")
        try:
            tokens = shlex.split(line, posix=True)
        except ValueError as exc:
            raise ParserError("Malformed Linux audit record") from exc
        fields: dict[str, str] = {}
        for token in tokens:
            if "=" in token:
                key, value = token.split("=", 1)
                fields[key] = value
        return fields

    @staticmethod
    def _serial(line: str) -> str | None:
        match = _MESSAGE.search(line)
        return match.group("serial") if match else None

    @staticmethod
    def _timestamp(line: str, fallback: datetime) -> datetime:
        match = _MESSAGE.search(line)
        if not match:
            return fallback.astimezone(UTC)
        return datetime.fromtimestamp(float(match.group("seconds")), tz=UTC)

    @staticmethod
    def _empty(value: str | None) -> str | None:
        return value if value and value not in {"-", "?", "(null)"} else None

    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        value = cls._empty(value)
        return None if value in {None, "localhost", "none"} else value
