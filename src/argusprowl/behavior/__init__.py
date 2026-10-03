"""Entity behavior tracking module.

Provides bounded first-seen behavioral detection through entity profiles.
"""

from argusprowl.behavior.entity_behavior_profile import (
    EntityBehaviorProfile,
    ProfileMaturity,
)

from argusprowl.behavior.bounded_value_set import BoundedValueSet

from argusprowl.behavior.entity_behavior_service import EntityBehaviorService

from argusprowl.behavior.entity_behavior_detector import EntityBehaviorDetector

from argusprowl.behavior.baseline import (
    BaselineClassification,
    BaselineClassificationResult,
    BaselineMaturityState,
)

from argusprowl.behavior.baseline_evidence import (
    BaselineEvidence,
    BaselineReasonCode,
)

from argusprowl.behavior.entity_behavior_persistence import (
    EntityBehaviorPersistence,
)

from argusprowl.behavior.analyst_behavior_query_service import (
    AnalystBehaviorQueryService,
)

from argusprowl.behavior.analyst_annotation import (
    AnalystAnnotation,
)

from argusprowl.behavior.analyst_annotation_persistence import (
    AnalystAnnotationPersistence,
)

from argusprowl.behavior.analyst_annotation_service import (
    AnalystAnnotationService,
)

__all__ = [
    "EntityBehaviorProfile",
    "ProfileMaturity",
    "BoundedValueSet",
    "EntityBehaviorService",
    "EntityBehaviorDetector",
    "BaselineClassification",
    "BaselineClassificationResult",
    "BaselineMaturityState",
    "BaselineEvidence",
    "BaselineReasonCode",
    "EntityBehaviorPersistence",
    "AnalystBehaviorQueryService",
    "AnalystAnnotation",
    "AnalystAnnotationPersistence",
    "AnalystAnnotationService",
]
