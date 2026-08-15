"""Alert-only deduplication services.

Events are never passed to this package: every raw and normalized event
continues through ingestion and detection independently.
"""

from app.deduplication.cache import DeduplicationCache, InMemoryDeduplicationCache
from app.deduplication.engine import AlertDeduplicationEngine, DeduplicationResult
from app.deduplication.fingerprint import AlertFingerprint, FingerprintConfig
from app.deduplication.models import DeduplicationState

__all__ = [
    "AlertDeduplicationEngine", "AlertFingerprint", "DeduplicationCache",
    "DeduplicationResult", "DeduplicationState", "FingerprintConfig", "InMemoryDeduplicationCache",
]
