    def test_combined_filters_are_and_with_or_within_dimension(self, service):
        match = make_alert(observations=[obs("T1046", "SUPPORTED", "Discovery")])
        wrong_type = make_alert(observations=[obs("T1046", "DIRECT", "Discovery")])
        wrong_tactic = make_alert(observations=[obs("T1046", "SUPPORTED", "Execution")])
        ordinary_mismatch = make_alert(observations=[obs("T1046", "SUPPORTED", "Discovery")], host="host-b")
        service._queue = _Queue([match, wrong_type, wrong_tactic, ordinary_mismatch])
        result = service.search(limit=10, technique_id=("T1046",), mapping_type="SUPPORTED", tactic="Discovery", host="host-a")
        assert result.alerts == (match,)

    def test_multiple_values_within_dimension_are_or(self, service):
        first = make_alert(observations=[obs("T1046")])
        second = make_alert(observations=[obs("T1059")])
        service._queue = _Queue([first, second])
        result = service.search(limit=10, technique_id=("T1046", "T1059"))
        assert len(result.alerts) == 2
        assert {a.alert_id for a in result.alerts} == {first.alert_id, second.alert_id}

    def test_subtechnique_filter_is_exact(self, service):
        alert = make_alert(observations=[obs(subtechnique="T1046.001")])
        service._queue = _Queue([alert])
        assert service.search(limit=10, subtechnique_id="T1046.001").alerts == (alert,)
        assert service.search(limit=10, subtechnique_id="T1046.002").alerts == ()

    def test_bounds_and_invalid_inputs(self, service):
        service._queue = _Queue([make_alert(observations=[obs()])])
        with pytest.raises(ValueError):
            service.search(limit=0)
        with pytest.raises(ValueError):
            service.search(limit=10, technique_id=())
        with pytest.raises(ValueError):
            service.search(limit=10, tactic=("x",) * 33)

    def test_malformed_observations_are_ignored_and_bounded(self, service):
        malformed = ["bad", None, {"technique_id": "T1059"}] * 100
        malformed.append({"technique_id": "T1046", "mapping_type": "DIRECT"})
        alert = make_alert(observations=malformed)
        service._queue = _Queue([alert])
        assert service.search(limit=10, technique_id="T1046").alerts == ()


class _Queue:
    def __init__(self, alerts):
        self._alerts = list(alerts)

    def list(self, **_kwargs):
        return list(self._alerts)


def test_queue_and_persistence_are_both_searched(tmp_path: Path):
    queue_alert = make_alert(observations=[obs()])
    persistent_alert = make_alert(observations=[obs("T1059")])
    persistence = AlertPersistence(tmp_path / "alerts.db", max_alerts=10)
    persistence.initialize()
    persistence.save_alert(persistent_alert)
    service = AlertSearchService(_Queue([queue_alert]), persistence, EntityCorrelationService())
    result = service.search(limit=10, technique_id="T1046")
    assert result.alerts == (queue_alert,)
    persistence.close()


def test_same_alert_deduplicates_and_queue_copy_is_authoritative(tmp_path: Path):
    alert_id = uuid4()
    created_at = datetime.now(UTC)
    persistent = make_alert(alert_id=alert_id, observations=[obs()], host="host-a", created_at=created_at)
    queue = make_alert(alert_id=alert_id, observations=[obs()], host="host-a", created_at=created_at)
    persistence = AlertPersistence(tmp_path / "alerts.db", max_alerts=10)
    persistence.initialize()
    persistence.save_alert(persistent)
    service = AlertSearchService(_Queue([queue]), persistence, EntityCorrelationService())
    result = service.search(limit=10, technique_id="T1046")
    assert result.status == AlertSearchStatus.AVAILABLE
    assert len(result.alerts) == 1
    assert result.alerts[0] == queue
    persistence.close()


def test_immutable_conflict_behavior_remains_degraded(tmp_path: Path):
    alert_id = uuid4()
    persistent = make_alert(alert_id=alert_id, observations=[obs()], host="host-a")
    queue = make_alert(alert_id=alert_id, observations=[obs("T1059")], host="host-a")
    persistence = AlertPersistence(tmp_path / "alerts.db", max_alerts=10)
    persistence.initialize()
    persistence.save_alert(persistent)
    service = AlertSearchService(_Queue([queue]), persistence, EntityCorrelationService())
    result = service.search(limit=10)
    assert result.status == AlertSearchStatus.DEGRADED
    assert result.reason == "payload_conflict"
    persistence.close()


def test_alert_manager_forwards_attck_filters():
    alert = make_alert(observations=[obs()])
    manager = AlertManager(alert_queue=_Queue([alert]))
    result = manager.search_alerts(limit=10, technique_id="T1046")
    assert result.alerts == (alert,)


def test_search_does_not_mutate_alert_security_or_attck_state(service):
    alert = make_alert(observations=[obs()])
    service._queue = _Queue([alert])
    before = alert.to_dict()
    result = service.search(limit=10, technique_id="T1046")
    assert result.alerts == (alert,)
    assert alert.to_dict() == before
