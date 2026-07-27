"""Abstract base class contracts for future Threat Hunter modules."""

from app.interfaces.alert_provider import AlertProvider
from app.interfaces.detector import Detector
from app.interfaces.event_subscriber import EventSubscriber
from app.interfaces.log_source import LogSource
from app.interfaces.parser import Parser
from app.interfaces.plugin import Plugin
from app.interfaces.reporter import Reporter
from app.interfaces.rule_engine import RuleEngine
from app.interfaces.storage import Storage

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
