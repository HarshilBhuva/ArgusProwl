"""Instance-scoped registry; plugin discovery is intentionally separate."""
from app.plugins.base_plugin import BasePlugin
from app.plugins.exceptions import PluginRegistrationError


class PluginRegistry:
    def __init__(self) -> None:
        self._plugins: dict[str, BasePlugin] = {}

    def register(self, plugin: BasePlugin) -> None:
        if plugin.name in self._plugins:
            raise PluginRegistrationError(f"Plugin '{plugin.name}' is already registered.")
        self._plugins[plugin.name] = plugin

    def unregister(self, name: str) -> BasePlugin | None:
        return self._plugins.pop(name, None)

    def get(self, name: str) -> BasePlugin | None:
        return self._plugins.get(name)

    def list(self) -> tuple[BasePlugin, ...]:
        return tuple(self._plugins.values())
