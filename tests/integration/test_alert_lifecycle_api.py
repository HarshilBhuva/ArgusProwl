# ---------------------------------------------------------------------------
# Alert Lifecycle Endpoint Tests
# ---------------------------------------------------------------------------

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from argusprowl.api.app import create_api_app
from argusprowl.alerting.alert_manager import AlertManager
from argusprowl.constants.severity import Severity
from argusprowl.dependency_injection.container import ServiceContainer
from argusprowl.lifecycle.queue import AlertQueue
from argusprowl.models.alert import Alert


@pytest.fixture
def alert_queue() -> AlertQueue:
    return AlertQueue(max_size=100)


@pytest.fixture
def sample_alert(alert_queue: AlertQueue) -> Alert:
    alert = Alert(
        title="Test Alert",
        description="Test Description",
        severity=Severity.HIGH,
        source="test-detector",
    )
    alert_queue.enqueue(alert)
    return alert


@pytest.fixture
def api_client(alert_queue: AlertQueue, sample_alert: Alert) -> TestClient:
    container = ServiceContainer.get_instance()
    container.register_singleton(AlertQueue, lambda: alert_queue)
    container.register_singleton(
        AlertManager,
        lambda: AlertManager(alert_queue=alert_queue),
    )
    app = create_api_app()
    return TestClient(app)


class TestAcknowledgeAlert:
    def test_acknowledges_open_alert(self, api_client: TestClient, sample_alert: Alert) -> None:
        response = api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/acknowledge")
        assert response.status_code == 200
        data = response.json()
        assert data["alert_id"] == str(sample_alert.alert_id)
        assert data["previous_state"] == "open"
        assert data["current_state"] == "acknowledged"

    def test_acknowledged_alert_cannot_be_acknowledged_again(
        self, api_client: TestClient, sample_alert: Alert
    ) -> None:
        api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/acknowledge")
        response = api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/acknowledge")
        assert response.status_code == 200
        data = response.json()
        assert data["current_state"] == "acknowledged"

    def test_missing_alert_returns_404(self, api_client: TestClient) -> None:
        response = api_client.post(
            "/api/v1/alerts/00000000-0000-0000-0000-000000000000/acknowledge"
        )
        assert response.status_code == 404

    def test_invalid_uuid_returns_404(self, api_client: TestClient) -> None:
        response = api_client.post("/api/v1/alerts/not-a-uuid/acknowledge")
        assert response.status_code == 404


class TestCloseAlert:
    def test_closes_open_alert(self, api_client: TestClient, sample_alert: Alert) -> None:
        # OPEN -> ACKNOWLEDGED -> CLOSED
        api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/acknowledge")
        response = api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/close")
        assert response.status_code == 200
        data = response.json()
        assert data["current_state"] == "closed"
        assert data["previous_state"] == "acknowledged"

    def test_closes_acknowledged_alert(self, api_client: TestClient, sample_alert: Alert) -> None:
        api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/acknowledge")
        response = api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/close")
        assert response.status_code == 200
        data = response.json()
        assert data["current_state"] == "closed"

    def test_missing_alert_returns_404(self, api_client: TestClient) -> None:
        response = api_client.post("/api/v1/alerts/00000000-0000-0000-0000-000000000000/close")
        assert response.status_code == 404

    def test_invalid_uuid_returns_404(self, api_client: TestClient) -> None:
        response = api_client.post("/api/v1/alerts/not-a-uuid/close")
        assert response.status_code == 404

    def test_closes_already_closed_alert(self, api_client: TestClient, sample_alert: Alert) -> None:
        api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/acknowledge")
        api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/close")
        response = api_client.post(f"/api/v1/alerts/{sample_alert.alert_id}/close")
        assert response.status_code == 200
        data = response.json()
        assert data["current_state"] == "closed"
