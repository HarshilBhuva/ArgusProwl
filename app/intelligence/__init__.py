"""Threat Hunter Intelligence and Context layer module (Phase 4.6C).

Provides environmental prevalence tracking, threat intelligence lookup interfaces,
and evidence fusion engine capabilities.
"""

from app.intelligence.fusion import EvidenceFusionEngine
from app.intelligence.prevalence import EnvironmentPrevalenceTracker
from app.intelligence.threat_intel import (
    InMemoryThreatIntelProvider,
    ThreatIntelProvider,
)

__all__ = [
    "EnvironmentPrevalenceTracker",
    "EvidenceFusionEngine",
    "InMemoryThreatIntelProvider",
    "ThreatIntelProvider",
]
