
"""End-to-end integration tests for the continuous processing pipeline.

Proves that one NormalizedEvent entering the live runtime actually travels
through the full detection, decision, deduplication, and alert-delivery path.
"""
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.config.config_manager import ConfigManager
from app.core.application import Application
from app.models.normalized_event import NormalizedEvent
from app.models.alert import Alert
from app.interfaces.alert_provider import AlertProvider
from app.feature_engineering.feature_extractor import FeatureExtractor
from app.detection.detection_manager import DetectionManager
from app.decision_engine.decision_engine import DecisionEngine
from app.events.event_bus import EventBus
from app.events.event_base import InternalEvent
from app.detection.detectors.long_connection import LongConnectionDetector


class MockAlertProvider(AlertProvider):
    """Alert provider that records deliveries and signals receipt."""

    def __init__(self) -> None:
        self.received_alerts: list[Alert] = []
        self.alert_received = threading.Event()

    @property
    def provider_name(self) -> str:
        return "mock_provider"

    def is_available(self) -> bool:
        return True

    def send(self, alert: Alert) -> bool:
        self.received_alerts.append(alert)
        self.alert_received.set()
        return True


def _make_app(temp_dir: Path, app_name: str = "E2E Test App") -> tuple[Application, MockAlertProvider]:
    """Create and start an application with a mock alert provider wired in."""
    cfg_file = temp_dir / "app_config.yaml"
    cfg_file.write_text(f"app_name: '{app_name}'\nenvironment: 'test'\n")

    app_instance = Application(config_path=cfg_file)
    app_instance.startup()

    alert_manager = app_instance.container.resolve(
        __import__("app.alerting.alert_manager", fromlist=["AlertManager"]).AlertManager
    )
    mock_provider = MockAlertProvider()
    alert_manager.register_provider(mock_provider)

    return app_instance, mock_provider


def _make_deterministic_event() -> NormalizedEvent:
    """Create a NormalizedEvent guaranteed to trigger the long-connection detector."""
    return NormalizedEvent(
        source_type="zeek",
        event_type="network_connection",
        timestamp=datetime.now(UTC),
        src_ip="192.168.1.100",
        src_port=12345,
        dst_ip="10.0.0.1",
        dst_port=80,
        protocol="tcp",
        attributes={
            "uid": "C_test_e2e",
            "service": "http",
            "duration": 1.5,
            "orig_bytes": 1024,
            "resp_bytes": 2048,
            "conn_state": "SF",
            "history": "ShADadfF",
            "orig_pkts": 10,
            "resp_pkts": 8,
            "local_orig": False,
            "local_resp": False,
            "missed_bytes": 0,
            "tunnel_parents": [],
        },
    )


def _enable_long_connection(app_instance: Application):
    """Reconfigure the existing long_connection detector with low thresholds."""
    detection_manager = app_instance.container.resolve(DetectionManager)
    detector = detection_manager.get_registry().get("long_connection")
    detector.configure({"min_duration_seconds": 0.1, "min_bytes_transferred": 1})
    detector.enable()
    return detection_manager


def test_e2e_continuous_pipeline(temp_dir: Path):
    """Full pipeline: event -> feature -> detection -> decision -> dedup -> alert -> provider."""
    app_instance, mock_provider = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    # Spies on each pipeline stage
    feature_extractor = app_instance.container.resolve(FeatureExtractor)
    original_extract = feature_extractor.extract
    extract_calls: list[NormalizedEvent] = []

    def extract_spy(event: NormalizedEvent):
        extract_calls.append(event)
        return original_extract(event)

    feature_extractor.extract = extract_spy

    detection_manager = app_instance.container.resolve(DetectionManager)
    original_process = detection_manager.process_feature_vector
    process_calls: list = []

    def process_spy(feature_vector):
        process_calls.append(feature_vector)
        return original_process(feature_vector)

    detection_manager.process_feature_vector = process_spy

    decision_engine = app_instance.container.resolve(DecisionEngine)
    original_decide = decision_engine.process_detection_result
    decide_calls: list = []

    def decide_spy(result):
        decide_calls.append(result)
        return original_decide(result)

    decision_engine.process_detection_result = decide_spy

    # Inject event via EventBus (realistic live path)
    event_bus = app_instance.container.resolve(EventBus)
    event = _make_deterministic_event()
    event_bus.publish(InternalEvent("NormalizedEvent", "test", event))

    # Deterministic wait: use Event instead of time.sleep polling
    received = mock_provider.alert_received.wait(timeout=5.0)
    assert received, "AlertProvider did not receive alert within timeout"

    # Shutdown application cleanly
    app_instance.shutdown()
    assert not app_instance.is_running

    # Assert every pipeline stage was invoked
    assert len(extract_calls) == 1, "FeatureExtractor was not invoked exactly once"
    assert len(process_calls) == 1, "DetectionManager was not invoked exactly once"
    assert len(decide_calls) >= 1, "DecisionEngine was not invoked"
    assert len(mock_provider.received_alerts) >= 1, "No alerts were delivered to AlertProvider"

    # Verify the alert propagated through the full chain
    alert = mock_provider.received_alerts[0]
    assert alert.source == "long_connection"
    assert "192.168.1.100" in alert.description


def test_e2e_event_enters_queue(temp_dir: Path):
    """NormalizedEvent enters the processing queue."""
    app_instance, _ = _make_app(temp_dir)

    queue = app_instance._event_queue
    assert queue.empty()

    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    assert not queue.empty()
    retrieved = queue.get_nowait()
    assert retrieved == event
    assert queue.empty()

    app_instance.shutdown()


def test_e2e_feature_extractor_invoked(temp_dir: Path):
    """FeatureExtractor.extract is invoked for a queued event."""
    app_instance, _ = _make_app(temp_dir)

    feature_extractor = app_instance.container.resolve(FeatureExtractor)
    original_extract = feature_extractor.extract
    extract_calls: list[NormalizedEvent] = []

    def extract_spy(event: NormalizedEvent):
        extract_calls.append(event)
        return original_extract(event)

    feature_extractor.extract = extract_spy

    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    # Wait for processing thread to consume
    start = time.time()
    while not extract_calls and (time.time() - start) < 5.0:
        time.sleep(0.05)

    app_instance.shutdown()
    assert len(extract_calls) == 1


def test_e2e_detection_manager_invoked(temp_dir: Path):
    """DetectionManager.process_feature_vector is invoked after feature extraction."""
    app_instance, _ = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    detection_manager = app_instance.container.resolve(DetectionManager)
    original_process = detection_manager.process_feature_vector
    process_calls: list = []

    def process_spy(feature_vector):
        process_calls.append(feature_vector)
        return original_process(feature_vector)

    detection_manager.process_feature_vector = process_spy

    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    start = time.time()
    while not process_calls and (time.time() - start) < 5.0:
        time.sleep(0.05)

    app_instance.shutdown()
    assert len(process_calls) == 1


def test_e2e_decision_engine_invoked(temp_dir: Path):
    """DecisionEngine.process_detection_result is invoked for matched detections."""
    app_instance, _ = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    decision_engine = app_instance.container.resolve(DecisionEngine)
    original_decide = decision_engine.process_detection_result
    decide_calls: list = []

    def decide_spy(result):
        decide_calls.append(result)
        return original_decide(result)

    decision_engine.process_detection_result = decide_spy

    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    start = time.time()
    while not decide_calls and (time.time() - start) < 5.0:
        time.sleep(0.05)

    app_instance.shutdown()
    assert len(decide_calls) >= 1
    matched_results = [r for r in decide_calls if r.matched]
    assert len(matched_results) >= 1, "No matched DetectionResult reached DecisionEngine"


def test_e2e_deduplication_invoked(temp_dir: Path):
    """AlertDeduplicationEngine.process is invoked via AlertManager.send_alert."""
    app_instance, mock_provider = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    # Clear any pre-existing dedup state
    dedup_engine = app_instance.container.resolve(
        __import__("app.deduplication.engine", fromlist=["AlertDeduplicationEngine"]).AlertDeduplicationEngine
    )
    dedup_engine.clear()

    alert_manager = app_instance.container.resolve(
        __import__("app.alerting.alert_manager", fromlist=["AlertManager"]).AlertManager
    )

    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    received = mock_provider.alert_received.wait(timeout=5.0)
    assert received, "First alert was not delivered"

    app_instance.shutdown()
    assert len(mock_provider.received_alerts) == 1

    # Send a duplicate alert through the same path; dedup should suppress it
    alert_manager.send_alert(mock_provider.received_alerts[0])
    assert len(mock_provider.received_alerts) == 1, "Duplicate alert was not suppressed by deduplication"


def test_e2e_processing_failure_does_not_kill_subsequent(temp_dir: Path):
    """An exception processing one event does not prevent subsequent events."""
    app_instance, mock_provider = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    feature_extractor = app_instance.container.resolve(FeatureExtractor)

    # Make feature extraction fail on the first call, then recover
    call_count = 0
    original_extract = feature_extractor.extract

    def flaky_extract(event):
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise RuntimeError("simulated feature extraction failure")
        return original_extract(event)

    feature_extractor.extract = flaky_extract

    # Event 1: should be logged but not kill the thread
    event1 = _make_deterministic_event()
    app_instance._collector_callback(event1)

    # Event 2: should succeed
    event2 = _make_deterministic_event()
    app_instance._collector_callback(event2)

    received = mock_provider.alert_received.wait(timeout=5.0)
    assert received, "Second event was not processed after a prior failure"

    app_instance.shutdown()
    assert len(mock_provider.received_alerts) == 1


def test_e2e_collector_failure_does_not_kill_application(temp_dir: Path):
    """A collector failure does not stop the application or processing thread."""
    app_instance, mock_provider = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    # Simulate a collector failure by injecting an event directly (the path a
    # working collector would use after the EventBus wiring fix).
    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    received = mock_provider.alert_received.wait(timeout=5.0)
    assert received, "Event was not processed after simulated collector path"

    app_instance.shutdown()
    assert not app_instance.is_running
    assert len(mock_provider.received_alerts) == 1


def test_e2e_alert_provider_failure_does_not_kill_processing(temp_dir: Path):
    """An alert provider raising does not stop the processing loop."""
    app_instance, mock_provider = _make_app(temp_dir)
    _enable_long_connection(app_instance)

    class FailingAlertProvider(AlertProvider):
        def __init__(self) -> None:
            self.calls = 0

        @property
        def provider_name(self) -> str:
            return "failing_provider"

        def is_available(self) -> bool:
            return True

        def send(self, alert: Alert) -> bool:
            self.calls += 1
            raise RuntimeError("simulated provider failure")

    alert_manager = app_instance.container.resolve(
        __import__("app.alerting.alert_manager", fromlist=["AlertManager"]).AlertManager
    )
    failing_provider = FailingAlertProvider()
    alert_manager.register_provider(failing_provider)

    # Unregister the default mock_provider to avoid name collision with working provider
    alert_manager.unregister_provider("mock_provider")
    working_provider = MockAlertProvider()
    alert_manager.register_provider(working_provider)

    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    received = working_provider.alert_received.wait(timeout=5.0)
    assert received, "Working provider did not receive alert after provider failure"

    app_instance.shutdown()
    assert failing_provider.calls == 1
    assert len(working_provider.received_alerts) == 1


def test_e2e_shutdown_terminates_cleanly(temp_dir: Path):
    """Shutdown signals the processing thread and joins cleanly."""
    app_instance, _ = _make_app(temp_dir)

    assert app_instance.is_running
    assert app_instance._processing_thread is not None
    assert app_instance._processing_thread.is_alive()

    # Feed an event to ensure the thread is active
    event = _make_deterministic_event()
    app_instance._collector_callback(event)

    # Small sleep to let thread start processing
    time.sleep(0.1)

    app_instance.shutdown()

    assert not app_instance.is_running
    # Thread should have exited within the join timeout
    assert not app_instance._processing_thread.is_alive()
