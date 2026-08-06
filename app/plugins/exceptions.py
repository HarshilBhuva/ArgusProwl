"""Plugin-framework-specific errors."""
from app.exceptions.exceptions import PluginError


class PluginRegistrationError(PluginError):
    """Raised when registry state would become invalid."""


class PluginValidationError(PluginError):
    """Raised when a plugin manifest fails structural validation."""
