"""Console alert provider.

Displays alerts to the console with color-coded severity levels.
"""

import sys
from datetime import UTC, datetime
from typing import Any

from app.interfaces.alert_provider import AlertProvider
from app.models.alert import Alert


class ConsoleAlertProvider(AlertProvider):
    """Displays alerts to the console.

    Formats and prints alerts with ANSI color coding based on severity.

    Attributes:
        provider_name: Provider identifier.
        use_colors: Whether to use ANSI color codes.
        include_timestamp: Whether to include timestamps in output.
    """

    # ANSI color codes
    COLORS = {
        "CRITICAL": "\033[91m",  # Red
        "HIGH": "\033[93m",      # Yellow
        "MEDIUM": "\033[94m",    # Blue
        "LOW": "\033[92m",       # Green
        "INFO": "\033[90m",      # Gray
        "RESET": "\033[0m",      # Reset
    }

    def __init__(
        self,
        use_colors: bool = True,
        include_timestamp: bool = True,
    ) -> None:
        """Initialize console alert provider.

        Args:
            use_colors: Whether to use ANSI color codes.
            include_timestamp: Whether to include timestamps.
        """
        self._provider_name = "console"
        self._use_colors = use_colors
        self._include_timestamp = include_timestamp
        self._available = True

    def send(self, alert: Alert) -> bool:
        """Display alert to console.

        Args:
            alert: Alert to display.

        Returns:
            True if alert was displayed successfully.
        """
        try:
            # Build output lines
            lines = []

            if self._include_timestamp:
                timestamp = alert.created_at.strftime("%Y-%m-%d %H:%M:%S UTC")
                lines.append(f"[{timestamp}]")

            # Add severity with color
            severity_str = alert.severity.name
            if self._use_colors and sys.stdout.isatty():
                color = self.COLORS.get(severity_str, self.COLORS["RESET"])
                reset = self.COLORS["RESET"]
                severity_colored = f"{color}[{severity_str}]{reset}"
            else:
                severity_colored = f"[{severity_str}]"

            lines.append(severity_colored)
            lines.append(f"Alert ID: {alert.alert_id}")
            lines.append(f"Title: {alert.title}")
            lines.append(f"Source: {alert.source}")
            lines.append(f"Description: {alert.description}")

            if alert.tags:
                lines.append(f"Tags: {', '.join(alert.tags)}")

            if alert.assessment_id:
                lines.append(f"Assessment ID: {alert.assessment_id}")
            if alert.detector_confidence is not None:
                lines.append(f"Detector Confidence: {alert.detector_confidence:.2f}")
            if alert.contextual_confidence is not None:
                lines.append(f"Contextual Confidence: {alert.contextual_confidence:.2f}")
            if alert.contextual_explanation:
                lines.append(f"Contextual Explanation: {alert.contextual_explanation}")
            if alert.investigation_pivots:
                lines.append(f"Investigation Pivots: {', '.join(alert.investigation_pivots)}")
            if alert.supporting_evidence:
                lines.append("Supporting Evidence:")
                lines.extend(self._format_evidence_items(alert.supporting_evidence))
            if alert.contradictory_evidence:
                lines.append("Contradictory Evidence:")
                lines.extend(self._format_evidence_items(alert.contradictory_evidence))
            if alert.entity_context:
                lines.append("Entity Context:")
                for key, value in alert.entity_context.items():
                    if value is not None:
                        lines.append(f"  {key}: {value}")

            if alert.metadata:
                # Show key metadata
                confidence = alert.metadata.get("confidence")
                if confidence is not None and alert.detector_confidence is None:
                    lines.append(f"Confidence: {confidence:.2f}")

                evidence = alert.metadata.get("evidence")
                if evidence:
                    lines.append("Evidence:")
                    lines.extend(self._format_evidence_items(evidence))

            # Print to console
            print("\n".join(lines))
            print("-" * 80)

            return True

        except Exception as exc:
            print(f"Error displaying alert to console: {exc}", file=sys.stderr)
            return False

    @staticmethod
    def _format_evidence_items(evidence: Any) -> list[str]:
        """Format structured or mapping evidence for console display.

        Detector evidence is a list of ``{field, observed, condition}``
        entries. Fusion evidence is a list of mappings with category /
        description / weight. Legacy payloads may still be a dict.
        """
        lines: list[str] = []
        if isinstance(evidence, dict):
            for key, value in evidence.items():
                lines.append(f"  {key}: {value}")
            return lines
        if isinstance(evidence, (list, tuple)):
            for item in evidence:
                if not isinstance(item, dict):
                    lines.append(f"  {item}")
                    continue
                field = item.get("field")
                if field is not None:
                    lines.append(f"  {field}: {item.get('observed')}")
                    continue
                category = item.get("category", "evidence")
                description = item.get("description", "")
                weight = item.get("weight")
                suffix = f" (weight {weight})" if weight is not None else ""
                if description:
                    lines.append(f"  {category}: {description}{suffix}")
                else:
                    lines.append(f"  {category}{suffix}")
        return lines

    def is_available(self) -> bool:
        """Check if console is available.

        Returns:
            True (console is always available).
        """
        return self._available

    @property
    def provider_name(self) -> str:
        """Provider identifier."""
        return self._provider_name

    def __repr__(self) -> str:
        """String representation."""
        return f"ConsoleAlertProvider(colors={self._use_colors})"