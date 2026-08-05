"""Horizontal scan detector.

Detects horizontal scanning where a source IP connects to the same port
across multiple destination IPs.
"""

from app.constants.severity import Severity
from app.detection.base_detector import BaseDetector
from app.feature_engineering.feature_vector import FeatureVector
from app.models.detection_result import DetectionResult


class HorizontalScanDetector(BaseDetector):
    """Detects horizontal port scanning behavior.

    Identifies when a source IP connects to the same destination port
    across multiple unique destination IPs, indicating horizontal
    scanning activity.

    Attributes:
        name: Detector identifier.
        min_unique_dst_ips: Minimum unique destination IPs.
        min_connection_rate: Minimum connections per second.
    """

    def __init__(
        self,
        min_unique_dst_ips: int = 5,
        min_connection_rate: float = 2.0,
        **kwargs: Any,
    ) -> None:
        """Initialize horizontal scan detector.

        Args:
            min_unique_dst_ips: Minimum unique destination IPs.
            min_connection_rate: Minimum connections per second.
            **kwargs: Additional configuration passed to BaseDetector.
        """
        super().__init__(
            name="horizontal_scan",
            description="Detects horizontal scanning across multiple IPs",
            **kwargs,
        )
        self._min_unique_dst_ips = min_unique_dst_ips
        self._min_connection_rate = min_connection_rate

    def detect(self, feature_vector: FeatureVector) -> DetectionResult:
        """Detect horizontal scanning behavior.

        Args:
            feature_vector: FeatureVector to analyze.

        Returns:
            DetectionResult indicating whether horizontal scan detected.
        """
        if not self.is_enabled():
            return DetectionResult(
                rule_id=self.name,
                event_id=feature_vector.vector_id,
                matched=False,
                severity=Severity.INFO,
                confidence=0.0,
                description="Detector is disabled",
            )

        unique_dst_ips = feature_vector.unique_dst_ips
        connection_rate = feature_vector.connection_rate
        is_multi_dst = feature_vector.is_multi_dst

        # Detection logic
        matched = (
            is_multi_dst
            and unique_dst_ips >= self._min_unique_dst_ips
            and connection_rate >= self._min_connection_rate
        )

        if matched:
            confidence = min(1.0, (unique_dst_ips / 10.0) * (connection_rate / 5.0))
            severity = Severity.HIGH if unique_dst_ips > 15 else Severity.MEDIUM

            description = (
                f"Horizontal scan detected from {feature_vector.src_ip}: "
                f"{unique_dst_ips} unique destination IPs, "
                f"{connection_rate:.1f} conn/sec"
            )

            evidence = {
                "unique_dst_ips": unique_dst_ips,
                "connection_rate": connection_rate,
                "dst_port": feature_vector.dst_port,
                "threshold_min_ips": self._min_unique_dst_ips,
                "threshold_min_rate": self._min_connection_rate,
            }

            self._increment_detections()

            return DetectionResult(
                rule_id=self.name,
                event_id=feature_vector.vector_id,
                matched=True,
                severity=severity,
                confidence=confidence,
                description=description,
                evidence=evidence,
            )

        return DetectionResult(
            rule_id=self.name,
            event_id=feature_vector.vector_id,
            matched=False,
            severity=Severity.INFO,
            confidence=0.0,
            description="No horizontal scan detected",
        )

    def configure(self, config: dict[str, Any]) -> None:
        """Update detector configuration.

        Args:
            config: Configuration dictionary with detector parameters.
        """
        super().configure(config)
        if "min_unique_dst_ips" in config:
            self._min_unique_dst_ips = config["min_unique_dst_ips"]
        if "min_connection_rate" in config:
            self._min_connection_rate = config["min_connection_rate"]