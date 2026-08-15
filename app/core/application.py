"""Composition root and lifecycle coordinator for the Threat Hunter platform.

Only this module wires concrete infrastructure to interfaces.  Use cases and
future plugins resolve contracts from the container rather than importing an
adapter directly.
"""
from datetime import UTC, datetime
from pathlib import Path

from app.config.config_manager import ConfigManager
from app.constants.log_names import LogName
from app.collectors.manager import CollectorManager
from app.collectors.registry import CollectorRegistry
from app.dependency_injection.container import ServiceContainer
from app.detection.detection_manager import DetectionManager
from app.detection.rule_loader import RuleLoader
from app.events.event_base import EventType, InternalEvent
from app.events.event_bus import EventBus
from app.exceptions.exceptions import LifecycleError
from app.interfaces.storage import Storage
from app.logging.logger_factory import LoggerFactory
from app.metrics.collector import MetricsCollector
from app.reliability.buffer import BoundedIngestionBuffer
from app.reliability.dead_letter import DeadLetterQueue
from app.reliability.retry import RetryPolicy
from app.deduplication.engine import AlertDeduplicationEngine
from app.models.configuration import AppConfiguration
from app.models.system_status import SystemStatus
from app.services.health_service import HealthService
from app.storage.sqlite_storage import SQLiteAdapter


class Application:
    """Owns runtime dependencies and makes startup/shutdown idempotent."""

    def __init__(self, config_path: str | Path | None = None, *, container: ServiceContainer | None = None) -> None:
        self._config_path = config_path
        self._start_time: datetime | None = None
        self._running = False
        self._config: AppConfiguration | None = None
        # A container per application prevents test and multi-instance state leaks.
        self._container = container or ServiceContainer()
        self._config_manager = ConfigManager()
        self._event_bus: EventBus | None = None
        self._logger = LoggerFactory.get_logger(LogName.CORE)

    def startup(self) -> None:
        if self._running:
            return
        try:
            self._config = self._config_manager.load(self._config_path)
            LoggerFactory.setup_logging(self._config.logging)
            self._logger = LoggerFactory.get_logger(LogName.CORE)
            self._start_time = datetime.now(UTC)
            self._event_bus = EventBus(async_dispatch=self._config.events.async_dispatch, worker_count=self._config.events.worker_count)
            self._register_services()
            self._running = True
            self._event_bus.publish(InternalEvent(EventType.SYSTEM_STARTUP, "application", {"environment": self._config.environment}))
            self._logger.info("%s started", self._config.app_name)
        except Exception as exc:
            self._safe_clear()
            raise LifecycleError("Application startup failed", {"reason": str(exc)}) from exc

    def shutdown(self) -> None:
        if not self._running:
            return
        assert self._event_bus is not None
        try:
            # Gracefully stop all collectors before tearing down the event bus.
            try:
                collector_manager = self._container.resolve(CollectorManager)
                collector_manager.stop_all()
            except Exception:
                pass  # Manager not registered yet or already down – proceed.
            self._event_bus.publish(InternalEvent(EventType.SYSTEM_SHUTDOWN, "application", {"uptime_seconds": self.uptime_seconds}))
        finally:
            self._running = False
            self._safe_clear()
            self._logger.info("Application shutdown complete")

    def _safe_clear(self) -> None:
        self._container.clear()
        if self._event_bus is not None:
            self._event_bus.close()

    def _register_services(self) -> None:
        assert self._config is not None and self._event_bus is not None
        self._container.register_singleton(ConfigManager, self._config_manager)
        self._container.register_singleton(EventBus, self._event_bus)
        metrics = MetricsCollector()
        self._container.register_singleton(MetricsCollector, metrics)
        reliability = self._config.reliability
        self._container.register_singleton(
            BoundedIngestionBuffer,
            BoundedIngestionBuffer(reliability.buffer.max_size, reliability.buffer.overflow_policy, metrics),
        )
        self._container.register_singleton(
            DeadLetterQueue, DeadLetterQueue(reliability.dead_letter.max_size, reliability.dead_letter.enabled, metrics),
        )
        self._container.register_singleton(
            RetryPolicy, RetryPolicy(reliability.retry.max_attempts, reliability.retry.initial_delay, reliability.retry.max_delay, reliability.retry.jitter),
        )
        self._container.register_singleton(
            AlertDeduplicationEngine,
            AlertDeduplicationEngine(cooldown=reliability.deduplication.default_cooldown, max_fingerprints=reliability.deduplication.max_fingerprints, metrics_collector=metrics),
        )
        # Existing detection wiring remains intact; normalized events are a
        # future boundary and deliberately do not alter Phase 1 detectors.
        self._container.register_singleton(
            DetectionManager, lambda: RuleLoader().build_detection_manager()
        )
        self._container.register_singleton(Storage, lambda: SQLiteAdapter(self._config.storage.database_path))
        self._container.register_singleton(HealthService, lambda: HealthService(self._start_time, self._config_manager, self._event_bus, self._container.resolve(Storage)))
        # Phase 2.1: Collector framework – registered after health so the
        # HealthService can optionally query it via the container.
        registry = CollectorRegistry()
        self._container.register_singleton(
            CollectorManager,
            lambda: CollectorManager(
                registry=registry,
                event_bus=self._event_bus,
                metrics_collector=metrics,
            ),
        )

    def health_check(self) -> SystemStatus:
        if not self._running:
            raise LifecycleError("Application is not running")
        return self._container.resolve(HealthService).check_health()

    @property
    def container(self) -> ServiceContainer:
        return self._container

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def config(self) -> AppConfiguration:
        if self._config is None:
            raise LifecycleError("Application has not been started")
        return self._config

    @property
    def uptime_seconds(self) -> float:
        return (datetime.now(UTC) - self._start_time).total_seconds() if self._start_time else 0.0
