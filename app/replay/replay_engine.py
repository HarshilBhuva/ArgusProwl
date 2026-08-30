"""Replay engine implementation.

Orchestrates log replay through the production detection pipeline.
"""

from pathlib import Path
from typing import Any, Callable

from app.detection.detection_manager import DetectionManager
from app.detection.detectors.beaconing_detector import BeaconingDetector
from app.detection.rule_loader import RuleLoader
from app.feature_engineering.feature_extractor import FeatureExtractor
from app.logging.logger_factory import LoggerFactory
from app.models.alert import Alert
from app.models.detection_result import DetectionResult
from app.models.normalized_event import NormalizedEvent
from app.replay.replay_reader import ReplayReader
from app.temporal.engine import TemporalEngine


class ReplayEngine:
    """Orchestrates log replay through the detection pipeline.

    Replays historical log files through the production ingestion,
    feature extraction, detection, and alerting pipeline for testing
    and debugging purposes.

    When a TemporalEngine is provided, replay uses the same observe()
    path as live processing. BeaconingDetector is optional and evaluated
    per event after temporal observation.

    Attributes:
        reader: ReplayReader for log file access.
        feature_extractor: FeatureExtractor for feature engineering.
        detection_manager: DetectionManager for running detectors.
    """

    def __init__(
        self,
        log_path: str | Path,
        feature_extractor: FeatureExtractor | None = None,
        detection_manager: DetectionManager | None = None,
        temporal_engine: TemporalEngine | None = None,
        beaconing_detector: BeaconingDetector | None = None,
    ) -> None:
        """Initialize replay engine.

        Args:
            log_path: Path to Zeek log file.
            feature_extractor: Optional FeatureExtractor instance.
            detection_manager: Optional DetectionManager instance.
            temporal_engine: Optional TemporalEngine used for the same
                observe() path as live processing.
            beaconing_detector: Optional BeaconingDetector evaluated per event.
        """
        self._reader = ReplayReader(log_path)
        self._feature_extractor = feature_extractor or FeatureExtractor()
        self._detection_manager = detection_manager or RuleLoader().build_detection_manager()
        self._temporal_engine = temporal_engine
        self._beaconing_detector = beaconing_detector

        self._logger = LoggerFactory.get_logger("replay")
        self._events_processed = 0
        self._alerts_generated = 0

    def _process_replay_event(
        self,
        event: NormalizedEvent,
        on_feature_vector: Callable[..., Any] | None = None,
    ) -> list[DetectionResult]:
        """Process one replayed event through the production-equivalent path.

        Temporal observation happens before feature extraction, matching
        Application._process_event().
        """
        if self._temporal_engine is not None:
            self._temporal_engine.observe(event)

        detection_results: list[DetectionResult] = []

        feature_vector = self._feature_extractor.extract(event)
        if feature_vector is not None:
            if on_feature_vector:
                on_feature_vector(feature_vector)
            detection_results.extend(
                self._detection_manager.process_feature_vector(feature_vector)
            )

        if self._beaconing_detector is not None and self._beaconing_detector.is_enabled():
            result = self._beaconing_detector.detect(event)
            if result.matched:
                detection_results.append(result)

        for result in detection_results:
            if result.matched:
                self._alerts_generated += 1

        return detection_results

    def run(self) -> list[Alert]:
        """Run replay through the detection pipeline.

        Returns:
            List of Alerts generated during replay.
        """
        self._logger.info("Starting replay from %s", self._reader._log_path)
        alerts: list[Alert] = []

        for event in self._reader.read_events():
            self._events_processed += 1
            self._process_replay_event(event)

        self._logger.info(
            "Replay complete: %d events processed, %d detections",
            self._events_processed,
            self._alerts_generated,
        )

        return alerts

    def run_with_callbacks(
        self,
        on_event: Any = None,
        on_feature_vector: Any = None,
        on_detection: Any = None,
        on_alert: Any = None,
    ) -> list[Alert]:
        """Run replay with callback hooks for monitoring.

        Args:
            on_event: Callback for each event (event: NormalizedEvent) -> None.
            on_feature_vector: Callback for each feature vector (fv: FeatureVector) -> None.
            on_detection: Callback for each detection (result: DetectionResult) -> None.
            on_alert: Callback for each alert (alert: Alert) -> None.

        Returns:
            List of Alerts generated during replay.
        """
        self._logger.info("Starting replay with callbacks from %s", self._reader._log_path)
        alerts: list[Alert] = []

        for event in self._reader.read_events():
            self._events_processed += 1

            if on_event:
                on_event(event)

            detection_results = self._process_replay_event(
                event,
                on_feature_vector=on_feature_vector,
            )

            for result in detection_results:
                if on_detection:
                    on_detection(result)

        self._logger.info(
            "Replay complete: %d events, %d detections",
            self._events_processed,
            self._alerts_generated,
        )

        return alerts

    def get_statistics(self) -> dict[str, Any]:
        """Get replay statistics.

        Returns:
            Dictionary containing replay statistics.
        """
        return {
            "reader": self._reader.get_statistics(),
            "events_processed": self._events_processed,
            "alerts_generated": self._alerts_generated,
            "temporal_enabled": self._temporal_engine is not None,
            "feature_extractor": {
                "window_size_seconds": self._feature_extractor.window_size_seconds,
                "active_windows": self._feature_extractor.active_window_count,
            },
            "detection_manager": self._detection_manager.get_statistics(),
        }

    @property
    def events_processed(self) -> int:
        """Total events processed during replay."""
        return self._events_processed

    @property
    def alerts_generated(self) -> int:
        """Total alerts generated during replay."""
        return self._alerts_generated

    def __repr__(self) -> str:
        """String representation."""
        return (
            f"ReplayEngine("
            f"events={self._events_processed}, "
            f"alerts={self._alerts_generated})"
        )
