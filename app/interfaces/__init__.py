"""Abstract base class contracts for future Threat Hunter modules."""

# Lazy imports to avoid circular dependencies
__all__ = [
    "AlertProvider",
    "Detector",
    "EventSubscriber",
    "LogSource",
    "Parser",
    "Plugin",
    "Reporter",
    "RuleEngine",
    "Storage",
]


def __getattr__(name: str) -> type:
    """Lazy import of interface classes to avoid circular dependencies."""
    if name == "AlertProvider":
        from app.interfaces.alert_provider import AlertProvider
        return AlertProvider
    elif name == "Detector":
        from app.interfaces.detector import Detector
        return Detector
    elif name == "EventSubscriber":
        from app.interfaces.event_subscriber import EventSubscriber
        return EventSubscriber
    elif name == "LogSource":
        from app.interfaces.log_source import LogSource
        return LogSource
    elif name == "Parser":
        from app.interfaces.parser import Parser
        return Parser
    elif name == "Plugin":
        from app.interfaces.plugin import Plugin
        return Plugin
    elif name == "Reporter":
        from app.interfaces.reporter import Reporter
        return Reporter
    elif name == "RuleEngine":
        from app.interfaces.rule_engine import RuleEngine
        return RuleEngine
    elif name == "Storage":
        from app.interfaces.storage import Storage
        return Storage
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
