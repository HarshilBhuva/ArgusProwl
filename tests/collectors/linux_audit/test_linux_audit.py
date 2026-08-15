from pathlib import Path

import pytest

from app.collectors.linux_audit import (
    LinuxAuditBookmarkStore,
    LinuxAuditParser,
    LinuxAuditRawRecord,
)
from app.collectors.linux_audit.events import AuditRecordAssembler
from app.exceptions.exceptions import ParserError


def _record(record_type: str, serial: int = 10, fields: str = "") -> LinuxAuditRawRecord:
    return LinuxAuditRawRecord(f"type={record_type} msg=audit(1710000000.123:{serial}): {fields}")


@pytest.mark.parametrize(
    "record_type",
    [
        "SYSCALL",
        "EXECVE",
        "USER_LOGIN",
        "USER_START",
        "USER_ACCT",
        "USER_CMD",
        "USER_ROLE_CHANGE",
        "USER_CHAUTHTOK",
        "CRED_ACQ",
        "CRED_REFR",
        "CRED_DISP",
        "USER_END",
    ],
)
def test_parser_maps_supported_audit_types(record_type: str) -> None:
    event = LinuxAuditParser().parse(
        _record(record_type, fields='acct="alice" exe="/usr/bin/id" addr=10.1.2.3')
    )
    assert (
        event.source_type == "linux_audit" and event.attributes["audit_record_type"] == record_type
    )
    assert event.username == "alice" and event.process_name == "/usr/bin/id"


def test_grouping_reconstructs_execve_and_is_bounded() -> None:
    parser = LinuxAuditParser()
    assembler = AuditRecordAssembler(1.0, 1)
    syscall = _record("SYSCALL", fields='exe="/usr/bin/python" pid=12 success=yes')
    execve = _record("EXECVE", fields='argc=2 a1="--version" a0="python"')
    assert not assembler.add("10", "SYSCALL", syscall, 0)
    assert not assembler.add("10", "EXECVE", execve, 0)
    event = parser.parse_group(assembler.flush()[0])
    assert event.event_type == "process_execution" and event.command_line == "python --version"
    assert event.attributes["execve_arguments"] == {"0": "python", "1": "--version"}
    assert assembler.add("11", "SYSCALL", syscall, 0) == []
    assert len(assembler.add("12", "SYSCALL", syscall, 0)) == 1


def test_parser_and_bookmark_handle_invalid_and_restart(tmp_path: Path) -> None:
    with pytest.raises(ParserError):
        LinuxAuditParser().parse("not audit")
    path = tmp_path / "bookmark.json"
    store = LinuxAuditBookmarkStore(path)
    assert store.load() is None
    store.save(4, 99)
    assert LinuxAuditBookmarkStore(path).load() == {"inode": 4, "offset": 99}
