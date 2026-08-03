"""Zeek log ingestion coordinator service.

Manages background thread execution for tailing Zeek logs, parsing records,
and publishing parsed ConnectionEvent instances to the EventBus.
"""

import threading
from typing import Any

from app.constants.log_names import LogName
from app.events.event_bus import EventBus
from app.exceptions.exceptions import ParserError, StorageError
from app.interfaces.log_source import LogSource
from app.interfaces.parser import Parser
from app.logging.logger_factory import LoggerFactory
from app.models.connection_event import ConnectionEvent


class ZeekIngestionService:
    """Service for coordinating real-time Zeek log ingestion."""

    def __init__(
        self,
        log_source: LogSource,
        parser: Parser,
        event_bus: EventBus | None = None,
    ) -> None:
        """Initialize ZeekIngestionService.

        Args:
            log_source: Data source providing raw log streams.
            parser: Log parser to convert raw lines to ConnectionEvent.
            event_bus: Event bus instance for dispatching parsed events.
        """
        self._log_source = log_source
        self._parser = parser
        self._event_bus = event_bus or EventBus.get_instance()
        self._logger = LoggerFactory.get_logger(LogName.INGESTION)

        self._thread: threading.Thread | None = None
        self._running = False
        self._lock = threading.Lock()

        # Ingestion metrics
        self._events_processed = 0
        self._parse_failures = 0
        self._dropped_events = 0

    def start(self) -> None:
        """Start the background log ingestion worker thread."""
        with self._lock:
            if self._running:
                self._logger.warning("Ingestion service is already running.")
                return

            self._running = True
            self._thread = threading.Thread(
                target=self._run_loop,
                name="ZeekIngestionWorker",
                daemon=True,
            )
            self._thread.start()
            self._logger.info("ZeekIngestionService started.")

    def stop(self) -> None:
        """Gracefully stop the background ingestion thread and disconnect source."""
        with self._lock:
            if not self._running:
                return
            self._running = False

        self._logger.info("Stopping ZeekIngestionService...")
        self._log_source.disconnect()

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
            self._thread = None

        self._logger.info("ZeekIngestionService stopped.")

    def process_line(self, raw_line: str) -> ConnectionEvent | None:
        """Process a single raw log line synchronously (useful for testing or batch mode).

        Args:
            raw_line: Unparsed log line.

        Returns:
            Populated :class:`ConnectionEvent` if parsed successfully, else None.
        """
        try:
            event = self._parser.parse(raw_line)
            if isinstance(event, ConnectionEvent):
                self._event_bus.publish(event)
                with self._lock:
                    self._events_processed += 1
                return event
        except ParserError as exc:
            with self._lock:
                self._parse_failures += 1
            self._logger.debug("Failed to parse log line: %s", exc)
        except Exception as exc:
            with self._lock:
                self._dropped_events += 1
            self._logger.error("Unexpected error processing log line: %s", exc)
        return None

    def _run_loop(self) -> None:
        """Worker thread entry point."""
        try:
            self._log_source.connect()
        except StorageError as exc:
            self._logger.error("Failed to connect log source: %s", exc)
            self._running = False
            return

        try:
            for raw_line in self._log_source.read_events():
                if not self._running:
                    break
                self.process_line(raw_line)
        except Exception as exc:
            self._logger.error("Ingestion loop encountered error: %s", exc, exc_info=True)
        finally:
            self._log_source.disconnect()
            self._running = False

    @property
    def is_running(self) -> bool:
        """Return True if background worker thread is active."""
        with self._lock:
            return self._running

    @property
    def metrics(self) -> dict[str, Any]:
        """Return current ingestion operational metrics."""
        with self._lock:
            return {
                "events_processed": self._events_processed,
                "parse_failures": self._parse_failures,
                "dropped_events": self._dropped_events,
            }
