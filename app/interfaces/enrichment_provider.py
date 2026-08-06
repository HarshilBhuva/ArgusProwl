"""IOC/context enrichment extension point."""
from abc import ABC, abstractmethod
from app.models.normalized_event import NormalizedEvent


class EnrichmentProvider(ABC):
    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    def enrich(self, event: NormalizedEvent) -> dict[str, object]: ...
