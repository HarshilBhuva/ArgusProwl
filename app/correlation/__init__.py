"""Endpoint ↔ network correlation package.

Provides bounded in-memory correlation between process identity and
network observations for enrichment of detection results.
"""

from app.correlation.correlation_model import (
    CorrelatedActivity,
    NetworkDirection,
    NetworkObservation,
    ProcessIdentity,
)
from app.correlation.correlator import EndpointCorrelator

__all__ = [
    "EndpointCorrelator",
    "CorrelatedActivity",
    "NetworkDirection",
    "NetworkObservation",
    "ProcessIdentity",
]
