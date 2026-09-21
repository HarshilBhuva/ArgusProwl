from unittest.mock import MagicMock
from app.services.telemetry_evidence_service import TelemetryEvidenceService

m = MagicMock(spec=TelemetryEvidenceService)
m.search.return_value = 1
print(f"search result: {m.search()}")
m.get_event.return_value = None
print(f"get_event result: {m.get_event('id')}")
