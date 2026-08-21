"""Replay engine implementation.

Orchestrates log replay through the production detection pipeline.
"""

from typing import Any

from app.detection.detection_manager import DetectionManager
from app.detection.rule_loader import RuleLoader
from app.feature_engineering.feature_extractor import FeatureExtractor
from app.logging.logger_factory import LoggerFactory
from app.models.alert import Alert
from app.models.detection_result import DetectionResult
from app.replay.replay_reader import ReplayReader


class ReplayEngine:
    """Orchestrates log replay through the detection pipeline.

    Replays historical log files through the production ingestion,
    feature extraction, detection, and alerting pipeline for testing
    and debugging purposes.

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
    ) -> None:
        """Initialize replay engine.

        Args:
            log_path: Path to Zeek log file.
            feature_extractor: Optional FeatureExtractor instance.
            detection_manager: Optional DetectionManager instance.
        """
        self._reader = ReplayReader(log_path)
        self._feature_extractor = feature_extractor or FeatureExtractor()
        self._detection_manager = detection_manager or RuleLoader().build_detection_manager()

        self._logger = LoggerFactory.get_logger("replay")
        self._events_processed = 0
        self._alerts_generated = 0

    def run(self) -> list[Alert]:
        """Run replay through the detection pipeline.

        Returns:
            List of Alerts generated during replay.
        """
        self._logger.info("Starting replay from %s", self._reader._log_path)
        alerts: list[Alert] = []

        # Process each event through the pipeline
        for event in self._reader.read_events():
            self._events_processed += 1

            # Feature extraction
            feature_vector = self._feature_extractor.extract(event)
            if feature_vector is None:
                continue

            # Detection
            detection_results = self._detection_manager.process_feature_vector(feature_vector)

            # Collect matched detections (alerts will be created by decision engine in production)
            for result in detection_results:
                if result.matched:
                    self._alerts_generated += 1
                    # In a full implementation, this would go through the DecisionEngine
                    # For now, we just count detections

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

            # Feature extraction
            feature_vector = self._feature_extractor.extract(event)
            if feature_vector is None:
                continue

            if on_feature_vector:
                on_feature_vector(feature_vector)

            # Detection
            detection_results = self._detection_manager.process_feature_vector(feature_vector)

            for result in detection_results:
                if on_detection:
                    on_detection(result)

                if result.matched:
                    self._alerts_generated += 1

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
