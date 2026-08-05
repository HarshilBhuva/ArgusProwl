"""Tests for YAML detector rule loading."""

from pathlib import Path

import pytest

from app.detection.detectors.port_scan import PortScanDetector
from app.detection.rule_loader import RuleLoader
from app.exceptions.exceptions import DetectionError


def test_load_default_rules_builds_configured_manager() -> None:
    manager = RuleLoader().build_detection_manager()

    assert manager.detector_count == 7
    assert manager.enabled_detector_count == 7
    assert isinstance(manager.get_registry().get("port_scan"), PortScanDetector)


def test_rule_parameters_configure_detector(tmp_path: Path) -> None:
    (tmp_path / "port_scan.yaml").write_text(
        "rule_id: port_scan\ndetector: PortScanDetector\nenabled: false\n"
        "parameters:\n  min_unique_ports: 99\n  min_connection_rate: 3.5\n"
    )

    detector = RuleLoader(tmp_path).build_detection_manager().get_registry().get("port_scan")

    assert detector.is_enabled() is False
    assert detector.get_config("min_unique_ports") == 99
    assert detector._min_unique_ports == 99
    assert detector._min_connection_rate == 3.5


def test_unknown_detector_is_rejected(tmp_path: Path) -> None:
    rule_file = tmp_path / "unknown.yaml"
    rule_file.write_text("rule_id: unknown\ndetector: ArbitraryCode\nparameters: {}\n")

    with pytest.raises(DetectionError, match="unsupported detector"):
        RuleLoader(tmp_path).load_rule(rule_file)


def test_rule_id_must_match_detector_name(tmp_path: Path) -> None:
    (tmp_path / "wrong.yaml").write_text(
        "rule_id: another_name\ndetector: PortScanDetector\nparameters: {}\n"
    )

    with pytest.raises(DetectionError, match="must match"):
        RuleLoader(tmp_path).build_detection_manager()
