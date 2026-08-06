"""Detection result data model.

Represents the outcome of running a detection rule or ML model
against an event.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.constants.severity import Severity


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """Immutable result of a detection evaluation.

    Attributes:
        result_id: Unique identifier.
        rule_id: The rule or model identifier that triggered.
        event_id: The event that was evaluated.
        matched: Whether the detection triggered.
        severity: Assessed severity if matched.
        confidence: Confidence score in ``[0.0, 1.0]``.
        description: Human-readable explanation.
        evidence: Supporting data extracted during evaluation.
        created_at: UTC timestamp of the evaluation.
    """

    rule_id: str
    event_id: UUID
    matched: bool
    severity: Severity = Severity.INFO
    confidence: float = 0.0
    description: str = ""
    result_id: UUID = field(default_factory=uuid4)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    evidence: dict[str, object] = field(default_factory=dict)
    schema_version: int = 1

    def __post_init__(self) -> None:
        """Validate constraints."""
        if not self.rule_id.strip():
            raise ValueError("DetectionResult rule_id must not be empty.")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError(
                f"Confidence must be between 0.0 and 1.0, got {self.confidence}"
            )
        if self.schema_version < 1:
            raise ValueError("DetectionResult schema_version must be positive.")

    @property
    def detection_id(self) -> UUID:
        """Canonical identity name; ``result_id`` remains for compatibility."""
        return self.result_id
