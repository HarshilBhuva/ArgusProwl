"""YAML-backed detector rule loading.

Rules are deliberately limited to a fixed allow-list of detector classes.  A
rule file therefore supplies configuration, rather than executable code.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app.constants.paths import ProjectPath
from app.detection.detection_manager import DetectionManager
from app.detection.detector_registry import DetectorRegistry
from app.detection.detectors.connection_flood import ConnectionFloodDetector
from app.detection.detectors.failed_connections import FailedConnectionsDetector
from app.detection.detectors.horizontal_scan import HorizontalScanDetector
from app.detection.detectors.long_connection import LongConnectionDetector
from app.detection.detectors.port_scan import PortScanDetector
from app.detection.detectors.syn_scan import SynScanDetector
from app.detection.detectors.vertical_scan import VerticalScanDetector
from app.exceptions.exceptions import DetectionError
from app.interfaces.detector import Detector


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """Validated configuration extracted from one detector rule file."""

    rule_id: str
    detector: str
    enabled: bool
    parameters: dict[str, Any]
    path: Path
    confidence: float = 0.0
    version: int = 1
    tactic: str | None = None
    technique: str | None = None


class RuleLoader:
    """Load validated YAML rules and construct configured detectors."""

    DETECTORS: dict[str, type[Detector]] = {
        "ConnectionFloodDetector": ConnectionFloodDetector,
        "FailedConnectionsDetector": FailedConnectionsDetector,
        "HorizontalScanDetector": HorizontalScanDetector,
        "LongConnectionDetector": LongConnectionDetector,
        "PortScanDetector": PortScanDetector,
        "SynScanDetector": SynScanDetector,
        "VerticalScanDetector": VerticalScanDetector,
    }

    def __init__(self, rules_dir: str | Path = ProjectPath.RULES_DIR) -> None:
        self._rules_dir = Path(rules_dir)

    def load_rules(self) -> list[RuleDefinition]:
        """Load every ``*.yaml`` rule in deterministic filename order."""
        if not self._rules_dir.is_dir():
            raise DetectionError(
                "Rules directory not found.", details={"path": str(self._rules_dir)}
            )

        rules = [self.load_rule(path) for path in sorted(self._rules_dir.glob("*.yaml"))]
        rule_ids = [rule.rule_id for rule in rules]
        if len(rule_ids) != len(set(rule_ids)):
            raise DetectionError("Duplicate rule_id found in rule files.")
        return rules

    def load_rule(self, path: str | Path) -> RuleDefinition:
        """Load and validate a single rule file."""
        rule_path = Path(path)
        try:
            with rule_path.open(encoding="utf-8") as rule_file:
                data = yaml.safe_load(rule_file)
        except (OSError, yaml.YAMLError) as exc:
            raise DetectionError(
                "Unable to load detector rule.", details={"path": str(rule_path), "error": str(exc)}
            ) from exc

        if not isinstance(data, dict):
            raise DetectionError("Rule root must be a mapping.", details={"path": str(rule_path)})

        rule_id = data.get("rule_id")
        detector = data.get("detector")
        enabled = data.get("enabled", True)
        parameters = data.get("parameters", {})
        confidence = data.get("confidence_threshold", 0.0)
        version = data.get("version", 1)
        tactic = data.get("tactic")
        technique = data.get("technique")

        if not isinstance(rule_id, str) or not rule_id:
            raise DetectionError("Rule must contain a non-empty rule_id.", details={"path": str(rule_path)})
        if detector not in self.DETECTORS:
            raise DetectionError(
                "Rule references an unsupported detector.",
                details={"path": str(rule_path), "detector": detector},
            )
        if not isinstance(enabled, bool):
            raise DetectionError("Rule enabled must be a boolean.", details={"path": str(rule_path)})
        if not isinstance(parameters, dict):
            raise DetectionError("Rule parameters must be a mapping.", details={"path": str(rule_path)})
        if not isinstance(confidence, (int, float)) or not 0.0 <= confidence <= 1.0:
            raise DetectionError(
                "Rule confidence_threshold must be a float in [0.0, 1.0].",
                details={"path": str(rule_path), "confidence": confidence},
            )
        if not isinstance(version, int) or version < 1:
            raise DetectionError(
                "Rule version must be a positive integer.",
                details={"path": str(rule_path), "version": version},
            )

        return RuleDefinition(rule_id, detector, enabled, parameters, rule_path, confidence, version, tactic, technique)

    def create_detector(self, rule: RuleDefinition) -> Detector:
        """Create the detector selected by *rule* with its YAML parameters."""
        detector_class = self.DETECTORS[rule.detector]
        try:
            detector = detector_class(
                enabled=rule.enabled,
                config=rule.parameters,
                confidence=rule.confidence,
                version=rule.version,
                **rule.parameters,
            )
        except (TypeError, ValueError) as exc:
            raise DetectionError(
                "Invalid detector parameters.",
                details={"rule_id": rule.rule_id, "error": str(exc)},
            ) from exc

        if detector.name != rule.rule_id:
            raise DetectionError(
                "Rule ID must match its detector name.",
                details={"rule_id": rule.rule_id, "detector_name": detector.name},
            )
        return detector

    def build_detection_manager(self) -> DetectionManager:
        """Create a manager containing every configured detector rule."""
        registry = DetectorRegistry()
        for rule in self.load_rules():
            registry.register(self.create_detector(rule))
        return DetectionManager(registry)
