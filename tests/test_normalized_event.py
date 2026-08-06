from datetime import UTC, datetime
from uuid import UUID

import pytest

from app.models.normalized_event import NormalizedEvent


def test_normalized_event_has_uuid_schema_and_round_trip() -> None:
    event = NormalizedEvent(
        source_type="zeek", event_type="connection", timestamp=datetime.now(UTC),
        src_ip="192.0.2.10", src_port=443, tags=("network",), attributes={"uid": "C1"},
    )
    assert isinstance(event.event_id, UUID)
    assert event.schema_version == 1
    restored = NormalizedEvent.from_dict(event.to_dict())
    assert restored.event_id == event.event_id
    assert restored.event_type == "connection"


def test_normalized_event_rejects_invalid_network_values() -> None:
    with pytest.raises(ValueError, match="src_ip"):
        NormalizedEvent(source_type="x", event_type="y", src_ip="not-an-ip")
    with pytest.raises(ValueError, match="src_port"):
        NormalizedEvent(source_type="x", event_type="y", src_port=65536)
