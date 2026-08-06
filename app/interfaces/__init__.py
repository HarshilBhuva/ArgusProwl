"""Contracts consumed by use cases and implemented by infrastructure adapters.

They are lazy-exported because event subscribers and the event bus reference
each other at type boundaries during application import.
"""

__all__ = [
    "AlertProvider", "Collector", "CorrelationEngine", "Detector", "EnrichmentProvider",
    "EventSubscriber", "LogSource", "Parser", "Plugin", "Reporter", "RuleEngine", "Storage",
]


def __getattr__(name: str) -> type:
    modules = {
        "AlertProvider": "alert_provider", "Collector": "collector",
        "CorrelationEngine": "correlation_engine", "Detector": "detector",
        "EnrichmentProvider": "enrichment_provider", "EventSubscriber": "event_subscriber",
        "LogSource": "log_source", "Parser": "parser", "Plugin": "plugin",
        "Reporter": "reporter", "RuleEngine": "rule_engine", "Storage": "storage",
    }
    try:
        module_name = modules[name]
    except KeyError as exc:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from exc
    module = __import__(f"app.interfaces.{module_name}", fromlist=[name])
    return getattr(module, name)
