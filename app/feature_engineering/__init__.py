"""Feature engineering package.

Provides sliding window aggregation, statistical calculations,
and feature vector generation for threat detection.
"""

from app.feature_engineering.feature_extractor import FeatureExtractor
from app.feature_engineering.feature_vector import FeatureVector
from app.feature_engineering.sliding_window import SlidingWindow

__all__ = ["FeatureExtractor", "FeatureVector", "SlidingWindow"]