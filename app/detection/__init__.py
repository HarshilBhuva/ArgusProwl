"""Detection package.

Provides detector registry, detection management, and concrete
threat detection implementations for network traffic analysis.
"""

from app.detection.detection_manager import DetectionManager
from app.detection.detector_registry import DetectorRegistry
from app.detection.rule_loader import RuleDefinition, RuleLoader
from app.detection.detectors.correlation_detector import CorrelationDetector

__all__ = ["DetectionManager", "DetectorRegistry", "RuleDefinition", "RuleLoader", "CorrelationDetector"]
