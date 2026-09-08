"""Alert manager implementation.

Orchestrates alert dispatch to registered alert providers.
"""

from typing import TYPE_CHECKING, Any
from uuid import UUID
import time

from app.interfaces.alert_provider import AlertProvider
from app.lifecycle.queue import AlertQueue, AlertQueueError, AlertQueueFull, AlertNotFound
from app.models.alert import Alert
from app.deduplication.engine import AlertDeduplicationEngine
from app.logging.logger_factory import LoggerFactory
from app.constants.log_names import LogName

if TYPE_CHECKING:
    from app.alerting.alert_persistence import AlertPersistence
    from app.constants.lifecycle import AlertLifecycleState
    from app.constants.priority import AlertPriority
    from app.constants.severity import Severity
    from app.services.alert_search_service import AlertSearchResult
    from app.attck.enrichment_service import AttckEnrichmentService


class AlertManager:
    """Manages alert dispatch to multiple providers.

    Coordinates delivery of security alerts to registered alert providers
    (console, JSON, email, Slack, etc.) and maintains an operational
    view through an optional AlertQueue.

    Attributes:
        providers: Dictionary of registered alert providers.
        alert_queue: Optional AlertQueue for operational views.
    """

    def __init__(
        self,
        deduplication_engine: AlertDeduplicationEngine | None = None,
        alert_queue: AlertQueue | None = None,
        alert_persistence: "AlertPersistence | None" = None,
        alert_search_service: "AlertSearchService | None" = None,
        attck_enrichment_service: "AttckEnrichmentService | None" = None,
    ) -> None:
        """Initialize alert manager.

        Args:
            deduplication_engine: Optional deduplication engine for filtering.
            alert_queue: Optional alert queue for operational views.
            alert_persistence: Optional persistence layer for durable storage.
            alert_search_service: Optional unified search service.
            attck_enrichment_service: Optional ATT&CK enrichment service.
        """
        self._providers: dict[str, AlertProvider] = {}
        self._total_alerts_dispatched = 0
        self._total_delivery_failures = 0
        self._deduplication_engine = deduplication_engine
        self._alert_queue = alert_queue
        self._alert_persistence = alert_persistence
        self._alert_search_service = alert_search_service
        self._attck_enrichment_service = attck_enrichment_service
        self._queue_dropped = 0
        self._last_queue_full_log_time = 0.0
        self._logger = LoggerFactory.get_logger(LogName.ALERT)

    def register_provider(self, provider: AlertProvider) -> None:
        """Register an alert provider.

        Args:
            provider: AlertProvider instance to register.

        Raises:
            TypeError: If provider doesn't implement AlertProvider interface.
            ValueError: If provider with same name already registered.
        """
        if not isinstance(provider, AlertProvider):
            raise TypeError(f"Object must implement AlertProvider interface: {type(provider)}")

        name = provider.provider_name
        if name in self._providers:
            raise ValueError(f"Alert provider '{name}' is already registered.")

        self._providers[name] = provider

    def unregister_provider(self, name: str) -> None:
        """Unregister an alert provider.

        Args:
            name: Provider name to unregister.

        Raises:
            KeyError: If provider not found.
        """
        if name not in self._providers:
            raise KeyError(f"Alert provider '{name}' not found.")
        del self._providers[name]

    def send_alert(self, alert: Alert) -> dict[str, bool]:
        """Send an alert to all registered providers and enqueue to operational view.

        The queue is an operational view only. Queue-full does not block
        provider delivery.

        Args:
            alert: Alert to dispatch.

        Returns:
            Dictionary mapping provider names to delivery success status.
        """
        if self._deduplication_engine is not None:
            decision = self._deduplication_engine.process(alert)
            if not decision.emit:
                return {}
            assert decision.alert is not None
            alert = decision.alert

        # Apply ATT&CK enrichment after decision finalization
        if self._attck_enrichment_service is not None:
            alert = self._attck_enrichment_service.enrich(alert)

        # Enqueue to operational view (non-blocking)
        if self._alert_queue is not None:
            try:
                self._alert_queue.enqueue(alert)
            except AlertQueueFull:
                # Queue full — log and continue. Provider delivery must not be blocked.
                self._queue_dropped += 1
                now = time.time()
                if now - self._last_queue_full_log_time > 60:
                    self._logger.warning(
                        "Alert queue is full (%d dropped); provider delivery continuing.",
                        self._queue_dropped
                    )
                    self._last_queue_full_log_time = now

        # Attempt persistence (non-blocking, failure is logged but not fatal)
        if self._alert_persistence is not None:
            try:
                self._alert_persistence.save_alert(alert)
            except Exception as exc:
                self._logger.warning("Failed to persist alert %s: %s", alert.alert_id, exc)

        results: dict[str, bool] = {}

        for provider_name, provider in self._providers.items():
            try:
                # Check if provider is available
                if not provider.is_available():
                    results[provider_name] = False
                    self._total_delivery_failures += 1
                    continue

                # Attempt delivery
                success = provider.send(alert)
                results[provider_name] = success

                if success:
                    self._total_alerts_dispatched += 1
                else:
                    self._total_delivery_failures += 1

            except Exception as exc:
                # Log error but continue with other providers
                print(f"Error sending alert via provider '{provider_name}': {exc}")
                results[provider_name] = False
                self._total_delivery_failures += 1

        return results

    def send_alert_async(self, alert: Alert) -> None:
        """Send an alert asynchronously (fire-and-forget).

        In production, this would use a task queue or background thread.
        For now, it just calls send_alert synchronously.

        Args:
            alert: Alert to dispatch.
        """
        self.send_alert(alert)

    def get_provider(self, name: str) -> AlertProvider:
        """Get a provider by name.

        Args:
            name: Provider name.

        Returns:
            AlertProvider instance.

        Raises:
            KeyError: If provider not found.
        """
        if name not in self._providers:
            raise KeyError(f"Alert provider '{name}' not found.")
        return self._providers[name]

    def get_all_providers(self) -> dict[str, AlertProvider]:
        """Get all registered providers.

        Returns:
            Dictionary mapping provider names to instances.
        """
        return self._providers.copy()

    def get_available_providers(self) -> dict[str, AlertProvider]:
        """Get all available (reachable) providers.

        Returns:
            Dictionary mapping available provider names to instances.
        """
        return {
            name: provider
            for name, provider in self._providers.items()
            if provider.is_available()
        }

    @property
    def provider_count(self) -> int:
        """Number of registered providers."""
        return len(self._providers)

    @property
    def total_alerts_dispatched(self) -> int:
        """Total number of alerts successfully dispatched."""
        return self._total_alerts_dispatched

    @property
    def total_delivery_failures(self) -> int:
        """Total number of delivery failures."""
        return self._total_delivery_failures

    def get_statistics(self) -> dict[str, Any]:
        """Get alert manager statistics.

        Returns:
            Dictionary containing alert manager statistics.
        """
        total_attempts = self._total_alerts_dispatched + self._total_delivery_failures
        success_rate = (
            self._total_alerts_dispatched / total_attempts if total_attempts > 0 else 0.0
        )

        stats: dict[str, Any] = {
            "registered_providers": self.provider_count,
            "total_alerts_dispatched": self._total_alerts_dispatched,
            "total_delivery_failures": self._total_delivery_failures,
            "success_rate": success_rate,
            "queue_dropped": self._queue_dropped,
        }

        # Queue statistics (operational view)
        if self._alert_queue is not None:
            stats.update({
                "queue_size": len(self._alert_queue),
                "queue_capacity": self._alert_queue.max_size,
                "queue_available": self._alert_queue.max_size - len(self._alert_queue),
                "queue_open": len(self._alert_queue.list(lifecycle_state=None, sort=False)),
                "queue_acknowledged": len(self._alert_queue.list(lifecycle_state=None, sort=False)),
                "queue_closed": len(self._alert_queue.list(lifecycle_state=None, sort=False)),
            })
            # O(n) counts for lifecycle states
            all_alerts = self._alert_queue.list(sort=False)
            from app.constants.lifecycle import AlertLifecycleState
            stats["queue_open"] = sum(
                1 for a in all_alerts if a.lifecycle_state == AlertLifecycleState.OPEN
            )
            stats["queue_acknowledged"] = sum(
                1 for a in all_alerts if a.lifecycle_state == AlertLifecycleState.ACKNOWLEDGED
            )
            stats["queue_closed"] = sum(
                1 for a in all_alerts if a.lifecycle_state == AlertLifecycleState.CLOSED
            )

        return stats

    def list_alerts(
        self,
        *,
        min_priority: "AlertPriority | None" = None,
        min_severity: "Severity | None" = None,
        rule_id: str | None = None,
        host: str | None = None,
        lifecycle_state: "AlertLifecycleState | None" = None,
        entity_key: str | None = None,
        incident_id: str | None = None,
        sort: bool = True,
    ) -> list[Alert]:
        """List alerts from the operational queue with optional filtering.

        Args:
            min_priority: Filter by minimum priority.
            min_severity: Filter by minimum severity.
            rule_id: Filter by rule ID.
            host: Filter by host.
            lifecycle_state: Filter by lifecycle state.
            entity_key: Filter by canonical entity key.
            incident_id: Filter by incident ID (as string).
            sort: Apply deterministic sorting (default True).

        Returns:
            List of matching alerts.
        """
        if self._alert_queue is None:
            return []
        return self._alert_queue.list(
            min_priority=min_priority,
            min_severity=min_severity,
            rule_id=rule_id,
            host=host,
            lifecycle_state=lifecycle_state,
            entity_key=entity_key,
            incident_id=incident_id,
            sort=sort,
        )

    def search_alerts(
        self,
        *,
        limit: int = 100,
        min_priority: "AlertPriority | None" = None,
        min_severity: "Severity | None" = None,
        rule_id: str | None = None,
        host: str | None = None,
        lifecycle_state: "AlertLifecycleState | None" = None,
        entity_key: str | None = None,
        incident_id: str | None = None,
    ) -> "AlertSearchResult":
        """Unified search across queue and persistence.

        Args:
            limit: Maximum number of alerts to return.
            min_priority: Filter by minimum priority.
            min_severity: Filter by minimum severity.
            rule_id: Filter by rule ID.
            host: Filter by host.
            lifecycle_state: Filter by lifecycle state.
            entity_key: Filter by canonical entity key.
            incident_id: Filter by incident ID.

        Returns:
            AlertSearchResult with merged, filtered, sorted alerts.
        """
        if self._alert_search_service is not None:
            return self._alert_search_service.search(
                limit=limit,
                min_priority=min_priority,
                min_severity=min_severity,
                rule_id=rule_id,
                host=host,
                lifecycle_state=lifecycle_state,
                entity_key=entity_key,
                incident_id=incident_id,
            )

        # Fallback: queue-only search wrapped in AlertSearchResult
        alerts = self.list_alerts(
            min_priority=min_priority,
            min_severity=min_severity,
            rule_id=rule_id,
            host=host,
            lifecycle_state=lifecycle_state,
            entity_key=entity_key,
            incident_id=incident_id,
            sort=True,
        )
        from app.services.alert_search_service import AlertSearchResult, AlertSearchStatus
        return AlertSearchResult(
            alerts=tuple(alerts),
            status=AlertSearchStatus.AVAILABLE,
        )

    def acknowledge_alert(self, alert_id: UUID) -> Alert:
        """Acknowledge an alert (OPEN -> ACKNOWLEDGED).

        Args:
            alert_id: The ID of the alert to acknowledge.

        Returns:
            The updated alert with lifecycle_state=ACKNOWLEDGED.

        Raises:
            AlertQueueError: If the queue is not available.
            AlertNotFound: If the alert is not in the queue.
            ValueError: If the transition is invalid.
        """
        if self._alert_queue is None:
            raise AlertQueueError("Alert queue is not available")
        return self._alert_queue.acknowledge(alert_id)

    def close_alert(self, alert_id: UUID) -> Alert:
        """Close an alert (OPEN/ACKNOWLEDGED -> CLOSED).

        Args:
            alert_id: The ID of the alert to close.

        Returns:
            The updated alert with lifecycle_state=CLOSED.

        Raises:
            AlertQueueError: If the queue is not available.
            AlertNotFound: If the alert is not in the queue.
            ValueError: If the transition is invalid.
        """
        if self._alert_queue is None:
            raise AlertQueueError("Alert queue is not available")
        return self._alert_queue.close(alert_id)

    def __repr__(self) -> str:
        """String representation."""
        return (
            f"AlertManager("
            f"providers={self.provider_count}, "
            f"dispatched={self._total_alerts_dispatched}, "
            f"failures={self._total_delivery_failures})"
        )
