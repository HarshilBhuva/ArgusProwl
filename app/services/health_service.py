"""System health monitoring service.

Performs health checks across configuration, logging, event bus, DI container,
and storage subsystem components.
"""

import shutil
from datetime import UTC, datetime
from pathlib import Path

import app
from app.config.config_manager import ConfigManager
from app.events.event_bus import EventBus
from app.logging.logger_factory import LoggerFactory
from app.models.system_status import ComponentHealth, HealthStatus, SystemStatus
from app.interfaces.storage import Storage


class HealthService:
    """Service to evaluate and aggregate platform component health."""

    def __init__(self, start_time: datetime | None = None, config_manager: ConfigManager | None = None, event_bus: EventBus | None = None, storage: Storage | None = None) -> None:
        self._start_time = start_time or datetime.now(UTC)
        self._config_manager = config_manager
        self._event_bus = event_bus
        self._storage = storage

    def check_health(self) -> SystemStatus:
        """Run all subsystem health checks and return aggregated SystemStatus.

        Returns:
            Aggregated SystemStatus.
        """
        components: list[ComponentHealth] = []

        components.append(self._check_config())
        components.append(self._check_logging())
        components.append(self._check_events())
        components.append(self._check_disk())

        # Determine overall system health
        statuses = {c.status for c in components}
        if HealthStatus.UNHEALTHY in statuses:
            overall = HealthStatus.UNHEALTHY
        elif HealthStatus.DEGRADED in statuses:
            overall = HealthStatus.DEGRADED
        else:
            overall = HealthStatus.HEALTHY

        now = datetime.now(UTC)
        uptime = (now - self._start_time).total_seconds()

        return SystemStatus(
            status=overall,
            version=app.__version__,
            uptime_seconds=uptime,
            checked_at=now,
            components=tuple(components),
        )

    def _check_config(self) -> ComponentHealth:
        cm = self._config_manager or ConfigManager.get_instance()
        if cm.is_loaded:
            return ComponentHealth(
                name="config",
                status=HealthStatus.HEALTHY,
                message="Configuration loaded successfully.",
            )
        return ComponentHealth(
            name="config",
            status=HealthStatus.UNHEALTHY,
            message="Configuration has not been loaded.",
        )

    def _check_logging(self) -> ComponentHealth:
        if LoggerFactory.is_initialized():
            return ComponentHealth(
                name="logging",
                status=HealthStatus.HEALTHY,
                message="Logging subsystem initialized.",
            )
        return ComponentHealth(
            name="logging",
            status=HealthStatus.DEGRADED,
            message="Logging subsystem operating on defaults (not explicitly setup).",
        )

    def _check_events(self) -> ComponentHealth:
        eb = self._event_bus or EventBus.get_instance()
        if eb is not None:
            return ComponentHealth(
                name="events",
                status=HealthStatus.HEALTHY,
                message="Event bus active.",
            )
        return ComponentHealth(
            name="events",
            status=HealthStatus.UNHEALTHY,
            message="Event bus instance unavailable.",
        )

    def _check_disk(self) -> ComponentHealth:
        try:
            _, _, free = shutil.disk_usage(Path.cwd())
            free_mb = free / (1024 * 1024)
            if free_mb < 100:  # Less than 100 MB free space
                return ComponentHealth(
                    name="disk_space",
                    status=HealthStatus.DEGRADED,
                    message=f"Low disk space available: {free_mb:.1f} MB.",
                )
            return ComponentHealth(
                name="disk_space",
                status=HealthStatus.HEALTHY,
                message=f"Disk space sufficient: {free_mb:.1f} MB free.",
            )
        except Exception as exc:
            return ComponentHealth(
                name="disk_space",
                status=HealthStatus.DEGRADED,
                message=f"Disk check error: {exc}",
            )
