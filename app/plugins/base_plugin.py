"""Minimal plugin contract; implementations are supplied only in later phases."""
from abc import ABC, abstractmethod
from app.models.system_status import HealthStatus
from app.plugins.plugin_manifest import PluginManifest


class BasePlugin(ABC):
    """Plugins declare metadata and explicitly participate in lifecycle wiring."""

    @property
    @abstractmethod
    def manifest(self) -> PluginManifest: ...

    @property
    def name(self) -> str: return self.manifest.name

    @property
    def version(self) -> str: return self.manifest.version

    @property
    def author(self) -> str: return self.manifest.author

    @property
    def description(self) -> str: return self.manifest.description

    @property
    def dependencies(self) -> tuple[str, ...]: return self.manifest.dependencies

    @abstractmethod
    def initialize(self) -> None: ...

    @abstractmethod
    def register(self) -> None: ...

    @abstractmethod
    def shutdown(self) -> None: ...

    @abstractmethod
    def health(self) -> HealthStatus: ...
