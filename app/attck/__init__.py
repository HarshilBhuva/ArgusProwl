"""ATT&CK knowledge package.

Provides the ATT&CK knowledge layer: validated local snapshots,
read-only knowledge service, and status reporting.
"""

from app.attck.knowledge_service import AttckKnowledgeService
from app.attck.models import AttckSnapshotMetadata, AttckTechnique, AttckTactic

__all__ = [
    "AttckKnowledgeService",
    "AttckSnapshotMetadata",
    "AttckTechnique",
    "AttckTactic",
]
