"""Safe discovery seam. Dynamic imports are intentionally deferred beyond Phase 1."""
from collections.abc import Iterable
from app.plugins.base_plugin import BasePlugin
from app.plugins.plugin_manifest import PluginManifest
from app.plugins.plugin_registry import PluginRegistry


class PluginLoader:
    """Validates explicitly supplied plugins; never scans or imports code by default."""
    def __init__(self, registry: PluginRegistry | None = None) -> None:
        self._registry = registry or PluginRegistry()

    def discover_plugins(self) -> tuple[BasePlugin, ...]:
        """Return no plugins until a future trusted discovery adapter is introduced."""
        return ()

    def validate_plugins(self, plugins: Iterable[BasePlugin] = ()) -> tuple[BasePlugin, ...]:
        validated = tuple(plugins)
        for plugin in validated:
            if not isinstance(plugin, BasePlugin):
                raise TypeError("Plugins must implement BasePlugin.")
            if not isinstance(plugin.manifest, PluginManifest):
                raise TypeError("Plugin manifest must be a PluginManifest.")
        return validated

    def load_plugins(self, plugins: Iterable[BasePlugin] = ()) -> tuple[BasePlugin, ...]:
        """Register already trusted objects; lifecycle calls stay under application control."""
        validated = self.validate_plugins(plugins)
        for plugin in validated:
            self._registry.register(plugin)
        return validated
