"""Unit tests for ZeekLogSource."""

import time
from pathlib import Path

import pytest

from app.exceptions.exceptions import StorageError
from app.services.zeek_log_source import ZeekLogSource


def test_zeek_log_source_non_existent_file(tmp_path: Path) -> None:
    """Test connecting to a non-existent file raises StorageError."""
    log_file = tmp_path / "non_existent.log"
    source = ZeekLogSource(log_path=log_file)

    with pytest.raises(StorageError):
        source.connect()

    assert not source.is_connected()


def test_zeek_log_source_basic_reading(tmp_path: Path) -> None:
    """Test reading lines from a log file, ignoring header comments."""
    log_file = tmp_path / "conn.log"
    content = (
        "#separator \\x09\n"
        "#set_separator ,\n"
        "#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto\n"
        "1590000000.000\tC12345\t192.168.1.10\t44321\t10.0.0.1\t80\ttcp\n"
        "#close 2026-08-03\n"
        "1590000001.000\tC12346\t192.168.1.11\t44322\t10.0.0.1\t80\ttcp\n"
    )
    log_file.write_text(content, encoding="utf-8")

    source = ZeekLogSource(log_path=log_file, poll_interval=0.01)
    source.connect()
    assert source.is_connected()

    events_iter = source.read_events()
    event1 = next(events_iter)
    assert "C12345" in event1

    event2 = next(events_iter)
    assert "C12346" in event2

    source.disconnect()
    assert not source.is_connected()


def test_zeek_log_source_tailing_and_stop(tmp_path: Path) -> None:
    """Test tailing new content appended to the file."""
    log_file = tmp_path / "conn.log"
    log_file.write_text("1590000000.000\tC1\t192.168.1.1\t100\t10.0.0.1\t80\ttcp\n", encoding="utf-8")

    source = ZeekLogSource(log_path=log_file, poll_interval=0.05)
    source.connect()

    events_iter = source.read_events()
    event1 = next(events_iter)
    assert "C1" in event1

    # Append new data
    with open(log_file, "a", encoding="utf-8") as f:
        f.write("1590000001.000\tC2\t192.168.1.2\t101\t10.0.0.1\t80\ttcp\n")

    event2 = next(events_iter)
    assert "C2" in event2

    source.disconnect()


def test_zeek_log_source_rotation(tmp_path: Path) -> None:
    """Test file rotation handling when file is rotated (unlinked and recreated)."""
    log_file = tmp_path / "conn.log"
    log_file.write_text("1590000000.000\tC1\t192.168.1.1\t100\t10.0.0.1\t80\ttcp\n", encoding="utf-8")

    source = ZeekLogSource(log_path=log_file, poll_interval=0.05)
    source.connect()

    events_iter = source.read_events()
    event1 = next(events_iter)
    assert "C1" in event1

    # Simulate log rotation (rename/unlink old file and recreate new file at same path)
    log_file.unlink()
    log_file.write_text("1590000002.000\tC_NEW\t192.168.1.3\t102\t10.0.0.1\t80\ttcp\n", encoding="utf-8")

    event2 = next(events_iter)
    assert "C_NEW" in event2

    source.disconnect()

