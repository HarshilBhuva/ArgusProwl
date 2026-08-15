"""Cancellation-aware retry policy for transient ingestion operations."""

import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from threading import Event
from typing import TypeVar

from app.exceptions.exceptions import ThreatHunterError
from app.metrics.metrics import Counter

T = TypeVar("T")


class TransientIngestionError(ThreatHunterError):
    """An ingestion failure for which a later attempt may succeed."""


class PermanentIngestionError(ThreatHunterError):
    """An ingestion failure which must not be retried."""


@dataclass(frozen=True, slots=True)
class RetryPolicy:
    """Finite exponential-backoff policy; processing is O(max_attempts)."""

    max_attempts: int = 3
    initial_delay: float = 0.1
    max_delay: float = 5.0
    jitter: bool = False

    def __post_init__(self) -> None:
        if self.max_attempts < 1 or self.initial_delay < 0 or self.max_delay < 0:
            raise ValueError("retry values must be non-negative and max_attempts positive")
        if self.max_delay < self.initial_delay:
            raise ValueError("max_delay must be >= initial_delay")

    def delay_for(self, failed_attempt: int, random_fn: Callable[[], float] = random.random) -> float:
        delay = min(self.max_delay, self.initial_delay * (2 ** (failed_attempt - 1)))
        return delay * (0.5 + random_fn()) if self.jitter else delay

    def execute(
        self, operation: Callable[[], T], *, cancellation: Event | None = None,
        sleep: Callable[[float], None] = time.sleep,
        retryable: tuple[type[BaseException], ...] = (TransientIngestionError,),
        on_retry: Callable[[int, BaseException], None] | None = None,
        retries_metric: Counter | None = None, retry_failures_metric: Counter | None = None,
    ) -> T:
        for attempt in range(1, self.max_attempts + 1):
            if cancellation is not None and cancellation.is_set():
                raise InterruptedError("retry cancelled")
            try:
                return operation()
            except PermanentIngestionError:
                if retry_failures_metric:
                    retry_failures_metric.increment()
                raise
            except retryable as exc:
                if attempt == self.max_attempts:
                    if retry_failures_metric:
                        retry_failures_metric.increment()
                    raise
                if retries_metric:
                    retries_metric.increment()
                if on_retry:
                    on_retry(attempt, exc)
                delay = self.delay_for(attempt)
                if cancellation is not None:
                    if cancellation.wait(delay):
                        raise InterruptedError("retry cancelled")
                else:
                    sleep(delay)
