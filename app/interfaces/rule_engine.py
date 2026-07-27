"""Rule engine interface.

Defines the contract for components that manage and evaluate
collections of detection rules.
"""

from abc import ABC, abstractmethod

from app.models.detection_result import DetectionResult
from app.models.event import Event


class RuleEngine(ABC):
    """Abstract rule engine.

    Implementations load, validate, and evaluate detection rules
    against incoming events.
    """

    @abstractmethod
    def load_rules(self, path: str) -> int:
        """Load detection rules from the given path.

        Args:
            path: Filesystem path to a rules directory or file.

        Returns:
            The number of rules successfully loaded.

        Raises:
            ConfigurationError: If the path is invalid or unreadable.
        """

    @abstractmethod
    def evaluate(self, event: Event) -> list[DetectionResult]:
        """Run all loaded rules against an event.

        Args:
            event: The event to evaluate.

        Returns:
            A list of detection results — one per rule that matched.
        """

    @abstractmethod
    def rule_count(self) -> int:
        """Return the number of currently loaded rules."""
