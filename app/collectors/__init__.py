"""Collector framework public API.

Import from this package to access all collector framework types without
reaching into sub-modules directly.

Example::

    from app.collectors import (
        BaseCollector,
        CollectorFactory,
        CollectorManager,
        CollectorMetrics,
        CollectorMetricsSnapshot,
        CollectorRegistry,
        CollectorState,
    )
"""

from app.collectors.base_collector import BaseCollector
from app.collectors.factory import CollectorFactory
from app.collectors.linux_audit import LinuxAuditCollector
from app.collectors.manager import CollectorManager
from app.collectors.metrics import CollectorMetrics, CollectorMetricsSnapshot
from app.collectors.registry import CollectorRegistry
from app.collectors.state import CollectorState
from app.collectors.suricata import SuricataCollector
from app.collectors.sysmon import SysmonCollector
from app.collectors.windows_event_log import WindowsEventCollector

__all__ = [
    "BaseCollector",
    "CollectorFactory",
    "CollectorManager",
    "CollectorMetrics",
    "CollectorMetricsSnapshot",
    "CollectorRegistry",
    "CollectorState",
    "LinuxAuditCollector",
    "SuricataCollector",
    "SysmonCollector",
    "WindowsEventCollector",
]
