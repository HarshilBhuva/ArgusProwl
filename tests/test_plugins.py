from app.models.system_status import HealthStatus
from app.plugins import BasePlugin, PluginLoader, PluginManifest, PluginRegistry


class ExamplePlugin(BasePlugin):
    @property
    def manifest(self) -> PluginManifest:
        return PluginManifest("example", "1.0.0", "test", "test plugin")

    def initialize(self) -> None: pass
    def register(self) -> None: pass
    def shutdown(self) -> None: pass
    def health(self) -> HealthStatus: return HealthStatus.HEALTHY


def test_plugin_registry_lifecycle() -> None:
    registry = PluginRegistry()
    plugin = ExamplePlugin()
    registry.register(plugin)
    assert registry.get("example") is plugin
    assert registry.list() == (plugin,)
    assert registry.unregister("example") is plugin


def test_plugin_loader_is_inert_without_explicit_plugins() -> None:
    loader = PluginLoader()
    assert loader.discover_plugins() == ()
    assert loader.load_plugins() == ()
