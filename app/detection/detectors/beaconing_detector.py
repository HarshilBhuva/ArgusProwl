"""Beaconing detector for suspicious periodic network behavior.

Detects potential C2 beaconing by analyzing temporal patterns in
network connections to the same destination.
"""

from __future__ import annotations

from typing import Any

from app.interfaces.detector import Detector
from app.models.detection_result import DetectionResult
from app.models.normalized_event import NormalizedEvent
from app.temporal.engine import TemporalEngine


class BeaconingDetector(Detector):
    """Detector for suspicious periodic network behavior (beaconing).

    Uses temporal analysis to identify destinations with regular
    connection intervals that may indicate C2 communication.

    This detector produces behavioral evidence, not maliciousness.
    A high periodicity score is evidence, not proof of C2.
    """

    def __init__(
        self,
        temporal_engine: TemporalEngine,
        min_observations: int = 10,
        min_duration_seconds: float = 300.0,
        periodicity_threshold: float = 0.7,
        confidence: float = 0.6,
        version: int = 1,
    ) -> None:
        """Initialize beaconing detector.

        Args:
            temporal_engine: Shared temporal engine for state tracking.
            min_observations: Minimum observations required for analysis.
            min_duration_seconds: Minimum duration for beaconing assessment.
            periodicity_threshold: Minimum periodicity score to flag.
            confidence: Base confidence score for detections.
            version: Rule version.
        """
        self._temporal_engine = temporal_engine
        self._min_observations = min_observations
        self._min_duration_seconds = min_duration_seconds
        self._periodicity_threshold = periodicity_threshold
        self._confidence = confidence
        self._version = version
        self._detections_count = 0

    @property
    def name(self) -> str:
        return "beaconing_detector"

    @property
    def description(self) -> str:
        return "Detects suspicious periodic network behavior (beaconing)"

    @property
    def rule_id(self) -> str:
        return "TH-NET-BEACON-001"

    @property
    def version(self) -> int:
        return self._version

    def is_enabled(self) -> bool:
        return True

    def detect(self, event: NormalizedEvent) -> DetectionResult:
        """Evaluate an event for beaconing behavior.

        Args:
            event: NormalizedEvent to evaluate.

        Returns:
            DetectionResult with beaconing evidence if triggered.
        """
        if event.dst_ip is None:
            return self._no_match(event)

        analysis = self._temporal_engine.get_analysis(event.dst_ip, event.dst_port)

        if analysis is None:
            return self._no_match(event)

        # Check minimum observations
        if analysis["count"] < self._min_observations:
            return self._no_match(event)

        # Check minimum duration
        if analysis["duration_seconds"] < self._min_duration_seconds:
            return self._no_match(event)

        # Check periodicity threshold
        if analysis["periodicity_score"] < self._periodicity_threshold:
            return self._no_match(event)

        # Build evidence
        evidence = [
            {"field": "destination", "observed": analysis["key"][0], "condition": "equals"},
            {"field": "destination_port", "observed": analysis["key"][1], "condition": "equals"},
            {"field": "observation_count", "observed": analysis["count"], "condition": "greater_than_or_equal"},
            {"field": "duration_seconds", "observed": analysis["duration_seconds"], "condition": "greater_than_or_equal"},
            {"field": "mean_interval", "observed": round(analysis["mean_interval"], 2), "condition": "equals"},
            {"field": "interval_dispersion", "observed": analysis["periodicity_classification"], "condition": "equals"},
            {"field": "periodicity_score", "observed": round(analysis["periodicity_score"], 3), "condition": "greater_than_or_equal"},
        ]

        self._detections_count += 1

        return DetectionResult(
            rule_id=self.rule_id,
            event_id=event.event_id,
            matched=True,
            confidence=self._confidence,
            description=(
                f"Suspicious periodic behavior detected: {analysis['count']} observations "
                f"to {analysis['key'][0]}:{analysis['key'][1]} over "
                f"{analysis['duration_seconds']:.0f}s with periodicity score "
                f"{analysis['periodicity_score']:.3f} ({analysis['periodicity_classification']})"
            ),
            explanation=(
                f"Destination {analysis['key'][0]}:{analysis['key'][1]} shows "
                f"{analysis['periodicity_classification']} periodicity with mean interval "
                f"{analysis['mean_interval']:.2f}s. This is behavioral evidence of "
                f"possible beaconing, not proof of C2."
            ),
            evidence=evidence,
            version=self._version,
        )

    def _no_match(self, event: NormalizedEvent) -> DetectionResult:
        """Return non-matching detection result."""
        return DetectionResult(
            rule_id=self.rule_id,
            event_id=event.event_id,
            matched=False,
        )

    def _increment_detections(self) -> None:
        """Increment detection counter (used by DetectionManager)."""
        self._detections_count += 1

    @property
    def detections_count(self) -> int:
        return self._detections_count
