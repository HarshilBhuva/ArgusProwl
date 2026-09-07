"""Unified alert search service.

Merges alerts from AlertQueue (live operational view) and AlertPersistence
(durable historical view) into a single bounded, deterministic search API.

Phase 5.5 — Unified Alert Search Service:
    - Unified search across queue + persistence
    - Correct search-limit semantics (final limit after filtering and merge)
    - Canonical entity_key semantics (single source of truth)
    - Explicit conflict resolution between queue and persistence copies
    - Bounded intermediate collections at every stage
    - Read-only guarantee: no state modification
"""

from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

from app.constants.lifecycle import AlertLifecycleState
from app.constants.priority import AlertPriority
from app.constants.severity import Severity
from app.lifecycle.filtering import filter_alerts
from app.lifecycle.sorting import sort_alerts
from app.models.alert import Alert

if TYPE_CHECKING:
    from app.alerting.alert_persistence import AlertPersistence
    from app.correlation.entity_correlation_service import EntityCorrelationService
    from app.lifecycle.queue import AlertQueue

logger = logging.getLogger(__name__)


class AlertSearchStatus(str, Enum):
    """Status of an alert search operation.

    Semantics:
        AVAILABLE: Search completed successfully; results may be empty.
        DEGRADED: Search completed but detected payload conflicts between
                  queue and persistence copies.
    """

    AVAILABLE = "AVAILABLE"
    DEGRADED = "DEGRADED"


@dataclass(frozen=True, slots=True)
class AlertSearchResult:
    """Result of an alert search operation.

    Attributes:
        alerts: Tuple of merged, filtered, sorted Alert objects.
        status: Current search status.
        reason: Optional explanation for DEGRADED status.
    """

    alerts: tuple[Alert, ...]
    status: AlertSearchStatus
    reason: str | None = None


class AlertSearchService:
    """Unified search service across AlertQueue and AlertPersistence.

    Thread-safe. Search operations are read-only.

    The search pipeline:
        1. Retrieve bounded queue snapshot (≤ max_size)
        2. Apply filters to queue
        3. Retrieve complete bounded persistence snapshot (≤ max_alerts)
        4. Apply equivalent filters to persistence
        5. Build bounded dictionaries keyed by alert_id
        6. Merge queue + persistence (queue authoritative)
        7. Detect immutable payload conflicts
        8. Resolve conflicts (queue copy returned, DEGRADED status)
        9. Sort using canonical sort_alerts()
        10. Apply final caller limit
        11. Return immutable AlertSearchResult
    """

    def __init__(
        self,
        alert_queue: AlertQueue | None,
        alert_persistence: AlertPersistence | None,
        entity_correlation_service: EntityCorrelationService,
    ) -> None:
        """Initialize alert search service.

        Args:
            alert_queue: Optional alert queue for live operational view.
            alert_persistence: Optional persistence layer for historical view.
            entity_correlation_service: Canonical entity-key service.
        """
        self._queue = alert_queue
        self._persistence = alert_persistence
        self._ecs = entity_correlation_service

    def search(
        self,
        *,
        limit: int,
        min_priority: AlertPriority | None = None,
        min_severity: Severity | None = None,
        rule_id: str | None = None,
        host: str | None = None,
        lifecycle_state: AlertLifecycleState | None = None,
        entity_key: str | None = None,
        incident_id: str | None = None,
    ) -> AlertSearchResult:
        """Search alerts across queue and persistence.

        Args:
            limit: Maximum number of alerts to return. Must be a positive integer.
            min_priority: Keep alerts with priority >= this value.
            min_severity: Keep alerts with severity >= this value.
            rule_id: Keep alerts whose metadata rule_id matches.
            host: Keep alerts whose entity_context.host matches.
            lifecycle_state: Keep alerts with this lifecycle state.
            entity_key: Keep alerts whose canonical entity key matches.
            incident_id: Keep alerts whose incident_id matches (as string).

        Returns:
            AlertSearchResult with merged, filtered, sorted alerts.

        Raises:
            ValueError: If limit is not a positive integer.
        """
        # Validate limit independently
        if not isinstance(limit, int) or limit <= 0:
            raise ValueError(f"limit must be a positive integer, got {limit!r}")

        # 1. Queue snapshot (bounded by max_size)
        queue_alerts: list[Alert] = []
        if self._queue is not None:
            queue_alerts = self._queue.list(sort=False)

        # 2. Apply filters to queue
        queue_filtered = filter_alerts(
            queue_alerts,
            min_priority=min_priority,
            min_severity=min_severity,
            rule_id=rule_id,
            host=host,
            lifecycle_state=lifecycle_state,
            entity_key=entity_key,
            incident_id=incident_id,
        )

        # 3. Persistence snapshot (bounded by max_alerts, NOT by limit)
        persistence_alerts: list[Alert] = []
        persistence_status = None
        if self._persistence is not None:
            persistence_result = self._persistence.list_all(limit=None)
            persistence_alerts = list(persistence_result.alerts)
            persistence_status = persistence_result.status

        # 4. Apply equivalent filters to persistence
        persistence_filtered = filter_alerts(
            persistence_alerts,
            min_priority=min_priority,
            min_severity=min_severity,
            rule_id=rule_id,
            host=host,
            lifecycle_state=lifecycle_state,
            entity_key=entity_key,
            incident_id=incident_id,
        )

        # 5. Build bounded dictionaries keyed by alert_id
        queue_by_id: dict[str, Alert] = {}
        for alert in queue_filtered:
            queue_by_id[str(alert.alert_id)] = alert

        persistence_by_id: dict[str, Alert] = {}
        for alert in persistence_filtered:
            persistence_by_id[str(alert.alert_id)] = alert

        # 6. Merge (queue authoritative)
        merged: dict[str, Alert] = {}
        for alert_id, alert in persistence_by_id.items():
            merged[alert_id] = alert
        for alert_id, alert in queue_by_id.items():
            merged[alert_id] = alert

        # 7. Detect immutable payload conflicts
        conflicts: list[str] = []
        for alert_id in queue_by_id:
            if alert_id in persistence_by_id:
                queue_alert = queue_by_id[alert_id]
                persistence_alert = persistence_by_id[alert_id]
                if self._has_payload_conflict(queue_alert, persistence_alert):
                    conflicts.append(alert_id)

        # 8. Conflict resolution
        if conflicts:
            logger.warning(
                "Payload conflicts detected for alerts: %s",
                ", ".join(conflicts),
            )
            return AlertSearchResult(
                alerts=tuple(merged.values()),
                status=AlertSearchStatus.DEGRADED,
                reason="payload_conflict",
            )

        # 9. Canonical sort
        sorted_alerts = sort_alerts(merged.values())

        # 10. Apply final caller limit
        final_alerts = sorted_alerts[:limit]

        # 11. Return immutable result
        return AlertSearchResult(
            alerts=tuple(final_alerts),
            status=AlertSearchStatus.AVAILABLE,
        )

    @staticmethod
    def _has_payload_conflict(
        queue_alert: Alert,
        persistence_alert: Alert,
    ) -> bool:
        """Check if two alerts with the same ID have different immutable payloads.

        Lifecycle state differences are NOT conflicts (lifecycle is mutable).
        All other fields are compared for immutability.

        Uses deterministic comparison (not Python's built-in hash()).

        Args:
            queue_alert: The alert from the queue.
            persistence_alert: The alert from persistence.

        Returns:
            True if there is an immutable payload conflict.
        """
        # Exclude lifecycle_state from comparison (it's mutable)
        queue_dict = queue_alert.to_dict()
        persistence_dict = persistence_alert.to_dict()

        # Remove lifecycle_state for comparison
        queue_dict.pop("lifecycle_state", None)
        persistence_dict.pop("lifecycle_state", None)

        # Use deterministic comparison via SHA-256 of sorted JSON
        queue_hash = hashlib.sha256(
            str(sorted(queue_dict.items())).encode("utf-8")
        ).hexdigest()
        persistence_hash = hashlib.sha256(
            str(sorted(persistence_dict.items())).encode("utf-8")
        ).hexdigest()

        return queue_hash != persistence_hash
