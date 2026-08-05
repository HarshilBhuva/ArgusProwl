"""Replay reader for log files.

Reads Zeek log files for replay through the detection pipeline.
"""

from pathlib import Path
from typing import Any, Iterator

from app.constants.log_names import LogName
from app.logging.logger_factory import LoggerFactory
from app.models.connection_event import ConnectionEvent
from app.services.zeek_conn_log_parser import ZeekConnLogParser


class ReplayReader:
    """Reads Zeek log files for replay.

    Parses log files and yields ConnectionEvents for processing
    through the detection pipeline.

    Attributes:
        log_path: Path to the log file.
        parser: Log parser instance.
    """

    def __init__(self, log_path: str | Path) -> None:
        """Initialize replay reader.

        Args:
            log_path: Path to Zeek log file.

        Raises:
            FileNotFoundError: If log file doesn't exist.
        """
        self._log_path = Path(log_path)
        if not self._log_path.exists():
            raise FileNotFoundError(f"Log file not found: {log_path}")

        self._parser = ZeekConnLogParser()
        self._logger = LoggerFactory.get_logger(LogName.INGESTION)

    def read_events(self) -> Iterator[ConnectionEvent]:
        """Read and parse events from log file.

        Yields:
            ConnectionEvent instances parsed from log file.
        """
        line_count = 0
        parse_errors = 0

        with open(self._log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue

                line_count += 1
                try:
                    event = self._parser.parse(line)
                    if isinstance(event, ConnectionEvent):
                        yield event
                except Exception as exc:
                    parse_errors += 1
                    self._logger.debug(f"Failed to parse line {line_count}: {exc}")

        self._logger.info(
            f"Replay complete: {line_count} lines processed, {parse_errors} errors"
        )

    def get_statistics(self) -> dict[str, Any]:
        """Get replay reader statistics.

        Returns:
            Dictionary with reader statistics.
        """
        return {
            "log_path": str(self._log_path),
            "file_exists": self._log_path.exists(),
            "file_size_bytes": self._log_path.stat().st_size if self._log_path.exists() else 0,
        }

    def __repr__(self) -> str:
        """String representation."""
        return f"ReplayReader(log_path={self._log_path})"