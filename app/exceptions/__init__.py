"""Custom exception hierarchy for the Threat Hunter platform."""

from app.exceptions.exceptions import (
    AlertError,
    ConfigurationError,
    DetectionError,
    EventError,
    ParserError,
    PluginError,
    StorageError,
    ThreatHunterError,
    ValidationError,
)

__all__ = [
    "AlertError",
    "ConfigurationError",
    "DetectionError",
    "EventError",
    "ParserError",
    "PluginError",
    "StorageError",
    "ThreatHunterError",
    "ValidationError",
]
