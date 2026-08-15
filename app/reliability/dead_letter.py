"""Bounded dead-letter handling for malformed telemetry."""

from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from threading import Lock
from typing import Any

from app.metrics.metrics import Counter
from app.metrics.collector import MetricsCollector


@dataclass(frozen=True, slots=True)
class DeadLetterRecord:
    source: str
    collector: str
    raw_payload: str | dict[str, Any] | None
    parser_error: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    source_location: str | int | None = None
    attempt_count: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)


class DeadLetterQueue:
    """A bounded diagnostic queue; newest records are rejected when full."""

    def __init__(self, max_size: int = 1000, enabled: bool = True, metrics_collector: MetricsCollector | None = None) -> None:
        if not isinstance(max_size, int) or max_size <= 0:
            raise ValueError("max_size must be a positive integer")
        self.max_size, self.enabled = max_size, enabled
        self._records: deque[DeadLetterRecord] = deque()
        self._lock = Lock()
        self.parse_errors = self._counter(metrics_collector, "parse_errors")
        self.dead_lettered_events = self._counter(metrics_collector, "dead_lettered_events")
        self.dead_letter_drops = self._counter(metrics_collector, "dead_letter_drops")

    @staticmethod
    def _counter(metrics: MetricsCollector | None, name: str) -> Counter:
        if metrics is None:
            return Counter(name)
        try:
            return metrics.get_counter(name)
        except KeyError:
            return metrics.register_counter(name)

    def add(self, record: DeadLetterRecord) -> bool:
        self.parse_errors.increment()
        if not self.enabled:
            self.dead_letter_drops.increment()
            return False
        with self._lock:
            if len(self._records) >= self.max_size:
                self.dead_letter_drops.increment()
                return False
            self._records.append(record)
            self.dead_lettered_events.increment()
            return True

    def snapshot(self) -> tuple[DeadLetterRecord, ...]:
        with self._lock:
            return tuple(self._records)

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)
