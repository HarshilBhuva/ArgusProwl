"""Threat Hunter Intelligence and Context layer module (Phase 4.6B).

Provides environmental prevalence tracking and threat intelligence lookup interfaces.
"""

from app.intelligence.prevalence import EnvironmentPrevalenceTracker
from app.intelligence.threat_intel import (
    InMemoryThreatIntelProvider,
    ThreatIntelProvider,
)

__all__ = [
    "EnvironmentPrevalenceTracker",
    "InMemoryThreatIntelProvider",
    "ThreatIntelProvider",
]
