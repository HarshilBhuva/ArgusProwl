"""Threat Hunter Intelligence and Context layer module (Phase 4.6D).

Provides environmental prevalence tracking, threat intelligence lookup interfaces,
evidence fusion, and contextual intelligence orchestration.
"""

from app.intelligence.fusion import EvidenceFusionEngine
from app.intelligence.prevalence import EnvironmentPrevalenceTracker
from app.intelligence.service import ContextualIntelligenceService
from app.intelligence.threat_intel import (
    InMemoryThreatIntelProvider,
    ThreatIntelProvider,
)

__all__ = [
    "ContextualIntelligenceService",
    "EnvironmentPrevalenceTracker",
    "EvidenceFusionEngine",
    "InMemoryThreatIntelProvider",
    "ThreatIntelProvider",
]
