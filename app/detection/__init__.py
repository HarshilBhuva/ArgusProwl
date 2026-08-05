"""Detection package.

Provides detector registry, detection management, and concrete
threat detection implementations for network traffic analysis.
"""

from app.detection.detection_manager import DetectionManager
from app.detection.detector_registry import DetectorRegistry

__all__ = ["DetectionManager", "DetectorRegistry"]