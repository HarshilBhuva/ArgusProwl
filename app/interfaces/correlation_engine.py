"""Cross-event correlation extension point."""
from abc import ABC, abstractmethod
from app.models.alert import Alert
from app.models.normalized_event import NormalizedEvent


class CorrelationEngine(ABC):
    @abstractmethod
    def correlate(self, event: NormalizedEvent) -> list[Alert]: ...
