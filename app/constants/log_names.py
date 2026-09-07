"""Logger name constants.

Using centralized names prevents typos and ensures consistent
logger hierarchy across the application.
"""


class LogName:
    """Named loggers used throughout the application.

    All names are dot-separated to form a hierarchy rooted at ``threat_hunter``.
    """

    ROOT: str = "threat_hunter"
    CONFIG: str = "threat_hunter.config"
    CORE: str = "threat_hunter.core"
    EVENTS: str = "threat_hunter.events"
    DI: str = "threat_hunter.di"
    HEALTH: str = "threat_hunter.health"
    CLI: str = "threat_hunter.cli"
    UTILS: str = "threat_hunter.utils"
    DETECTION: str = "threat_hunter.detection"
    PLUGIN: str = "threat_hunter.plugin"
    STORAGE: str = "threat_hunter.storage"
    ALERT: str = "threat_hunter.alert"
    INGESTION: str = "threat_hunter.ingestion"
    COLLECTOR: str = "threat_hunter.collector"
    COLLECTOR_MANAGER: str = "threat_hunter.collector.manager"
    ATTCK: str = "threat_hunter.attck"

