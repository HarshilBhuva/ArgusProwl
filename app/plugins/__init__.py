"""Plugin extension framework. Phase 1 performs no automatic plugin loading."""
from app.plugins.base_plugin import BasePlugin
from app.plugins.plugin_loader import PluginLoader
from app.plugins.plugin_manifest import PluginManifest
from app.plugins.plugin_registry import PluginRegistry

__all__ = ["BasePlugin", "PluginLoader", "PluginManifest", "PluginRegistry"]
