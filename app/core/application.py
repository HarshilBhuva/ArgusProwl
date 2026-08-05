"""Main application orchestration class.

Manages application lifecycle: startup, service registration, health checks, and shutdown.
"""

from datetime import UTC, datetime
from pathlib import Path

from app.config.config_manager import ConfigManager
from app.detection.detection_manager import DetectionManager
from app.detection.rule_loader import RuleLoader
from app.constants.log_names import LogName
from app.dependency_injection.container import ServiceContainer
from app.events.event_base import EventType, InternalEvent
from app.events.event_bus import EventBus
from app.exceptions.exceptions import ThreatHunterError
from app.logging.logger_factory import LoggerFactory
from app.models.configuration import AppConfiguration
from app.models.system_status import SystemStatus
from app.services.health_service import HealthService


class Application:
    """Core Threat Hunter application lifecycle manager."""

    def __init__(self, config_path: str | Path | None = None) -> None:
        self._config_path = config_path
        self._start_time: datetime | None = None
        self._running: bool = False
        self._config: AppConfiguration | None = None

        self._container = ServiceContainer.get_instance()
        self._event_bus = EventBus.get_instance()
        self._logger = LoggerFactory.get_logger(LogName.CORE)

    def startup(self) -> None:
        """Initialize all subsystems and register core services.

        Raises:
            ThreatHunterError: If startup sequence fails.
        """
        if self._running:
            self._logger.warning("Application startup called but already running.")
            return

        self._start_time = datetime.now(UTC)

        try:
            # 1. Load configuration
            config_mgr = ConfigManager.get_instance()
            self._config = config_mgr.load(self._config_path)

            # 2. Setup logging
            LoggerFactory.setup_logging(self._config.logging)
            self._logger = LoggerFactory.get_logger(LogName.CORE)
            self._logger.info("Initializing %s v0.1.0", self._config.app_name)

            # 3. Register core services in DI container
            self._register_services()

            # 4. Publish startup event
            self._running = True
            self._event_bus.publish(
                InternalEvent(
                    event_type=EventType.SYSTEM_STARTUP,
                    source="application",
                    payload={"environment": self._config.environment},
                )
            )

            self._logger.info("%s started successfully.", self._config.app_name)

        except Exception as exc:
            self._logger.critical("Application startup failed: %s", exc, exc_info=True)
            self._event_bus.publish(
                InternalEvent(
                    event_type=EventType.ERROR_OCCURRED,
                    source="application",
                    payload={"phase": "startup", "error": str(exc)},
                )
            )
            raise ThreatHunterError(f"Startup failed: {exc}") from exc

    def shutdown(self) -> None:
        """Perform graceful application shutdown."""
        if not self._running:
            return

        self._logger.info("Initiating application shutdown...")

        try:
            self._event_bus.publish(
                InternalEvent(
                    event_type=EventType.SYSTEM_SHUTDOWN,
                    source="application",
                    payload={"uptime_seconds": self.uptime_seconds},
                )
            )
        except Exception as exc:
            self._logger.error("Error publishing shutdown event: %s", exc)

        self._running = False
        self._logger.info("Application shutdown complete.")

    def health_check(self) -> SystemStatus:
        """Perform a platform health check.

        Returns:
            Current SystemStatus.
        """
        health_service = self._container.resolve(HealthService)
        return health_service.check_health()

    def _register_services(self) -> None:
        """Register core platform services into DI container."""
        # Singleton services
        self._container.register_singleton(ConfigManager, ConfigManager.get_instance)
        self._container.register_singleton(EventBus, self._event_bus)
        self._container.register_singleton(
            DetectionManager,
            lambda: RuleLoader().build_detection_manager(),
        )

        # Health service
        start_time = self._start_time
        self._container.register_singleton(
            HealthService,
            lambda: HealthService(start_time=start_time),
        )

        self._logger.debug("Core services registered in DI container.")

    @property
    def is_running(self) -> bool:
        """Return True if application is running."""
        return self._running

    @property
    def config(self) -> AppConfiguration:
        """Get application configuration."""
        if self._config is None:
            raise RuntimeError("Application has not been started yet.")
        return self._config

    @property
    def uptime_seconds(self) -> float:
        """Return elapsed uptime in seconds."""
        if self._start_time is None:
            return 0.0
        return (datetime.now(UTC) - self._start_time).total_seconds()
