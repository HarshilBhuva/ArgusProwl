"""Temporal detection package.

Provides bounded in-memory state tracking and periodicity analysis
for detecting suspicious beaconing behavior.
"""

from app.temporal.engine import TemporalEngine
from app.temporal.periodicity import (
    calculate_coefficient_of_variation,
    calculate_periodicity_score,
    classify_periodicity,
)
from app.temporal.temporal_state import TemporalBucket, TemporalObservation

__all__ = [
    "TemporalEngine",
    "TemporalBucket",
    "TemporalObservation",
    "calculate_periodicity_score",
    "classify_periodicity",
    "calculate_coefficient_of_variation",
]
