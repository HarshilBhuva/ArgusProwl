"""Alert manager implementation.

Orchestrates alert dispatch to registered alert providers.
"""

from typing import Any

from app.interfaces.alert_provider import AlertProvider
from app.models.alert import Alert
from app.deduplication.engine import AlertDeduplicationEngine


class AlertManager:
    """Manages alert dispatch to multiple providers.

    Coordinates delivery of security alerts to registered alert providers
    (console, JSON, email, Slack, etc.).

    Attributes:
        providers: Dictionary of registered alert providers.
    """

    def __init__(self, deduplication_engine: AlertDeduplicationEngine | None = None) -> None:
        """Initialize alert manager."""
        self._providers: dict[str, AlertProvider] = {}
        self._total_alerts_dispatched = 0
        self._total_delivery_failures = 0
        self._deduplication_engine = deduplication_engine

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
        """Send an alert to all registered providers.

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

        return {
            "registered_providers": self.provider_count,
            "total_alerts_dispatched": self._total_alerts_dispatched,
            "total_delivery_failures": self._total_delivery_failures,
            "success_rate": success_rate,
        }

    def __repr__(self) -> str:
        """String representation."""
        return (
            f"AlertManager("
            f"providers={self.provider_count}, "
            f"dispatched={self._total_alerts_dispatched}, "
            f"failures={self._total_delivery_failures})"
        )
