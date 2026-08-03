"""Zeek log source implementation.

Provides continuous real-time tailing of Zeek log files (e.g., conn.log)
with automatic rotation detection, comment header filtering, and graceful shutdown.
"""

import os
import time
from collections.abc import Iterator
from pathlib import Path

from app.constants.log_names import LogName
from app.exceptions.exceptions import StorageError
from app.interfaces.log_source import LogSource
from app.logging.logger_factory import LoggerFactory


class ZeekLogSource(LogSource):
    """LogSource implementation for tailing Zeek log files continuously.

    Handles file creation, rotation (inode change or file truncation),
    and skips Zeek header comment lines starting with ``#``.
    """

    def __init__(
        self,
        log_path: str | Path,
        poll_interval: float = 0.5,
        read_from_start: bool = True,
    ) -> None:
        """Initialize ZeekLogSource.

        Args:
            log_path: Path to the Zeek log file (e.g. ``conn.log``).
            poll_interval: Delay in seconds between EOF checks when tailing.
            read_from_start: If True, reads existing content from position 0;
                if False, seeks to EOF on initial connect.
        """
        self._path = Path(log_path)
        self._poll_interval = poll_interval
        self._read_from_start = read_from_start
        self._file = None
        self._connected = False
        self._should_stop = False
        self._logger = LoggerFactory.get_logger(LogName.CORE)
        self._current_ino: int | None = None

    def connect(self) -> None:
        """Establish connection by opening target log file.

        Raises:
            StorageError: If the log file cannot be opened or does not exist.
        """
        if self._connected:
            return

        self._should_stop = False
        try:
            if not self._path.exists():
                raise StorageError(
                    f"Zeek log file does not exist: {self._path}",
                    details={"path": str(self._path)},
                )

            self._file = open(self._path, "r", encoding="utf-8", errors="replace")
            stat = self._path.stat()
            self._current_ino = stat.st_ino

            if not self._read_from_start:
                self._file.seek(0, os.SEEK_END)

            self._connected = True
            self._logger.info("Connected to Zeek log source: %s", self._path)

        except OSError as exc:
            self._connected = False
            self._file = None
            raise StorageError(
                f"Failed to connect to Zeek log source '{self._path}': {exc}",
                details={"path": str(self._path)},
            ) from exc

    def disconnect(self) -> None:
        """Cleanly release log source file handle and stop reading."""
        self._should_stop = True
        self._connected = False
        if self._file:
            try:
                self._file.close()
            except OSError as exc:
                self._logger.warning("Error closing log file handle: %s", exc)
            finally:
                self._file = None
        self._logger.info("Disconnected Zeek log source: %s", self._path)

    def is_connected(self) -> bool:
        """Return whether the log source handle is active."""
        return self._connected and self._file is not None

    def read_events(self) -> Iterator[str]:
        """Yield raw non-header log lines continuously from the file.

        Tails the file in real-time, detecting log rotation or file truncation.
        Ignores lines beginning with ``#``.

        Yields:
            Raw string lines representing log records.
        """
        if not self.is_connected():
            raise StorageError(
                "Cannot read events: ZeekLogSource is not connected.",
                details={"path": str(self._path)},
            )

        while self._connected and not self._should_stop:
            line = self._read_line_with_rotation_check()
            if line is None:
                # EOF reached, pause before polling again
                time.sleep(self._poll_interval)
                continue

            line = line.strip()
            if not line or line.startswith("#"):
                continue

            yield line

    def _read_line_with_rotation_check(self) -> str | None:
        """Read a single line from the file, detecting rotation or truncation."""
        if not self._file:
            return None

        line = self._file.readline()
        if line:
            return line

        # At EOF: check for file rotation or truncation
        try:
            if not self._path.exists():
                return None

            stat = self._path.stat()
            # Rotation check 1: Inode changed
            # Rotation check 2: File size truncated smaller than current offset
            current_pos = self._file.tell()
            if stat.st_ino != self._current_ino or stat.st_size < current_pos:
                self._logger.info(
                    "Detected log rotation for %s. Reopening new file.", self._path
                )
                self._file.close()
                self._file = open(self._path, "r", encoding="utf-8", errors="replace")
                self._current_ino = stat.st_ino
                return self._file.readline() or None
        except OSError as exc:
            self._logger.warning("OSError during rotation check on %s: %s", self._path, exc)

        return None
