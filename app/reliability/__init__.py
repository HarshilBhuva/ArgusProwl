"""Bounded ingestion reliability primitives.

These services sit between parsing and downstream processing.  They do not
deduplicate events; alert deduplication is deliberately a separate concern.
"""

from app.reliability.buffer import BoundedIngestionBuffer, OverflowPolicy
from app.reliability.dead_letter import DeadLetterQueue, DeadLetterRecord

__all__ = [
    "BoundedIngestionBuffer", "DeadLetterQueue", "DeadLetterRecord",
    "OverflowPolicy",
]
