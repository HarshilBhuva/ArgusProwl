"""Batch contextual-intelligence lookup regression tests."""

from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from argusprowl.intelligence.service import ContextualIntelligenceService
from argusprowl.models.context import EntityContext, PrevalenceResult
from argusprowl.models.detection_result import DetectionResult


def _result(rule_id: str, domain: str) -> DetectionResult:
    return DetectionResult(
        rule_id=rule_id,
        event_id=uuid4(),
        matched=True,
        evidence=[{"field": "domain", "observed": domain, "condition": "equals"}],
    )


def _event() -> SimpleNamespace:
    return SimpleNamespace(
        hostname=None,
        process_name=None,
        pid=None,
        username=None,
        src_ip=None,
        dst_ip=None,
        dst_port=None,
        timestamp=None,
        attributes={},
    )


def test_evaluate_many_reuses_only_identical_context_lookups() -> None:
    prevalence = Mock()
    prevalence.get_prevalence.return_value = PrevalenceResult(dest_host_count=2)
    provider = Mock()
    provider.lookup_domain.return_value = None
    fusion = Mock()
    fusion.fuse.side_effect = lambda detection_result, **kwargs: detection_result.rule_id

    service = ContextualIntelligenceService(
        fusion_engine=fusion,
        prevalence_tracker=prevalence,
        threat_intel_provider=provider,
    )

    results = service.evaluate_many(
        [
            _result("RULE-A", "same.example"),
            _result("RULE-B", "same.example"),
            _result("RULE-C", "other.example"),
        ],
        _event(),
    )

    assert results == ["RULE-A", "RULE-B", "RULE-C"]
    assert prevalence.get_prevalence.call_count == 2
    assert provider.lookup_domain.call_count == 2
    assert fusion.fuse.call_count == 3
    assert [call.kwargs["detection_result"].rule_id for call in fusion.fuse.call_args_list] == [
        "RULE-A",
        "RULE-B",
        "RULE-C",
    ]
    assert fusion.fuse.call_args_list[0].kwargs["entity_context"] == EntityContext(
        domain="same.example"
    )


def test_evaluate_delegates_to_batch_path() -> None:
    service = ContextualIntelligenceService()
    result = _result("RULE-A", "same.example")
    service.extract_entity_context = Mock(return_value=EntityContext(domain="same.example"))
    service.prevalence_tracker.get_prevalence = Mock(return_value=None)
    service.threat_intel_provider.lookup_domain = Mock(return_value=None)
    service.fusion_engine.fuse = Mock(return_value="assessment")

    assert service.evaluate(result, _event()) == "assessment"
    service.fusion_engine.fuse.assert_called_once()


def test_evaluate_many_empty_input_has_no_side_effects() -> None:
    prevalence = Mock()
    provider = Mock()
    fusion = Mock()
    service = ContextualIntelligenceService(
        fusion_engine=fusion,
        prevalence_tracker=prevalence,
        threat_intel_provider=provider,
    )

    assert service.evaluate_many([], _event()) == []
    prevalence.get_prevalence.assert_not_called()
    provider.lookup_domain.assert_not_called()
    provider.lookup_ip.assert_not_called()
    fusion.fuse.assert_not_called()
