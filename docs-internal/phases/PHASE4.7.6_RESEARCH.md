# PHASE 4.7.6 RESEARCH — Alert Queue DI Integration & Operational Views

## 1. Executive Summary

Phase 4.7.6 research determines whether and how `AlertQueue` should be integrated into the production runtime architecture. The audit reveals that:

- **AlertQueue is currently isolated** from the production pipeline — it exists as a standalone operational component with no DI registration or runtime integration.
- **The production path** flows: `DecisionEngine → AlertManager → Provider` with no queue staging.
- **DI container** uses singleton pattern with lazy initialization; `AlertQueue` is not registered.
- **AlertManager** owns provider dispatch and has redundant deduplication logic.
- **Replay and live paths** use separate `DecisionEngine` instances but share the same pipeline structure.

**Recommendation**: Implement **Option C** — embed the queue inside `AlertManager` as a bounded operational view. This is the smallest safe change that:
- Provides explicit DI ownership
- Maintains live/replay parity
- Preserves all existing invariants
- Adds minimal operational statistics
- Does not alter provider contracts

## 2. Current Runtime Audit

### 2.1 Production Alert Flow

Traced through `app/core/application.py`:

```python
# Application._process_event() (lines 240-290)
decision_engine = self._container.resolve(DecisionEngine)
alert_manager = self._container.resolve(AlertManager)

# ... detection pipeline ...

alert = decision_engine.process_detection_result(result, assessment=assessment)
if alert is not None:
    alert_manager.send_alert(alert)  # Direct to providers
```

**Key finding**: `AlertQueue` is NOT in the production path. Alerts go directly from `DecisionEngine` to `AlertManager` to providers.

### 2.2 AlertManager Responsibilities

From `app/alerting/alert_manager.py`:

- **Provider dispatch**: `send_alert(alert)` iterates registered providers
- **Deduplication check**: Has its own `AlertDeduplicationEngine` instance (redundant with DecisionEngine's)
- **Statistics tracking**: `_total_alerts_dispatched`, `_total_delivery_failures`
- **No queue integration**: No operational view, no filtering, no sorting

### 2.3 DecisionEngine Flow

From `app/decision_engine/decision_engine.py`:

1. `process_detection_result()` creates `Alert` from `DetectionResult`
2. Applies contextual assessment if available
3. Runs deduplication via `self._deduplication.process(alert)`
4. Returns `Alert` or `None` (if suppressed)
5. **No queue integration** — returns alert directly to caller

## 3. DI Audit

### 3.1 Container Architecture

From `app/dependency_injection/container.py`:

- **Singleton pattern**: Services registered via `register_singleton()`
- **Lazy initialization**: `resolve()` creates instance on first call
- **Thread-safe**: Uses `RLock` for container operations
- **Global instance**: `ServiceContainer.get_instance()` provides singleton access

### 3.2 Current Registrations

From `app/core/application.py` `_register_services()`:

```python
self._container.register_singleton(ConfigManager, self._config_manager)
self._container.register_singleton(MetricsCollector, metrics)
self._container.register_singleton(BoundedIngestionBuffer, ...)
self._container.register_singleton(AlertDeduplicationEngine, ...)
self._container.register_singleton(DetectionManager, ...)
self._container.register_singleton(Storage, ...)
self._container.register_singleton(HealthService, ...)
self._container.register_singleton(CollectorManager, ...)
self._container.register_singleton(FeatureExtractor, ...)
self._container.register_singleton(TemporalEngine, ...)
self._container.register_singleton(DecisionEngine, ...)
self._container.register_singleton(AlertManager, ...)
self._container.register_singleton(ContextualIntelligenceService, ...)
```

**Finding**: `AlertQueue` is NOT registered. No DI integration exists.

### 3.3 Lifetime Analysis

- All services are **singletons** (shared across the application)
- `AlertQueue` would naturally be a singleton (process-local operational state)
- No lifecycle or ownership problems introduced by singleton registration
- Queue state is process-local and lost on restart (by design)

## 4. AlertManager Audit

### 4.1 Current Responsibility Boundary

`AlertManager` owns:
- Provider registration/unregistration
- Alert dispatch to providers
- Delivery statistics
- Redundant deduplication check

### 4.2 Queue Integration Options Evaluated

#### Option A: Queue Before AlertManager

```
DecisionEngine → AlertQueue → AlertManager → Provider
```

**Advantages**:
- Clean separation: queue owns operational state, manager owns dispatch
- Queue can buffer alerts before dispatch
- Easy to add queue statistics

**Disadvantages**:
- Requires changing `Application._process_event()` to enqueue first
- AlertManager still needs to know about queue for dispatch
- Adds indirection without clear benefit

#### Option B: Queue After AlertManager

```
DecisionEngine → AlertManager → AlertQueue → Provider
```

**Advantages**:
- AlertManager controls dispatch flow
- Queue acts as staging before provider delivery

**Disadvantages**:
- Violates separation of concerns (queue should not block dispatch)
- Provider delivery becomes dependent on queue capacity
- Complex error handling if queue is full

#### Option C: Queue Inside AlertManager (RECOMMENDED)

```
DecisionEngine → AlertManager
                   ├── Queue (operational view)
                   └── Provider (dispatch)
```

**Advantages**:
- **Smallest change**: Only modifies `AlertManager`
- **Explicit ownership**: AlertManager owns both dispatch and operational view
- **No pipeline changes**: `Application._process_event()` unchanged
- **Backward compatible**: Existing callers unaffected
- **Natural boundary**: AlertManager already coordinates alert delivery

**Disadvantages**:
- AlertManager becomes slightly more complex
- Queue is not independently resolvable from DI (but can be exposed via property)

#### Option D: Independent Queue (Current State)

```
DecisionEngine → AlertManager → Provider
                    ↓
                 AlertQueue (separate, unused)
```

**Advantages**:
- No changes required
- Queue remains testable in isolation

**Disadvantages**:
- Queue is dead code in production
- No operational visibility
- Wastes Phase 4.7.5C investment

### 4.3 Recommended: Option C

**Rationale**:
1. **Minimal change**: Only `AlertManager` needs modification
2. **Explicit ownership**: AlertManager already coordinates alert lifecycle
3. **No pipeline disruption**: `Application._process_event()` unchanged
4. **Backward compatible**: Existing tests and callers unaffected
5. **Natural fit**: Queue is an operational view of alerts, not a delivery stage

## 5. Deduplication Audit

### 5.1 Current Deduplication Layers

**Layer 1**: `DecisionEngine._deduplication` (primary)
- Located in `app/decision_engine/decision_engine.py`
- Processes alert before returning to caller
- Suppresses duplicates based on fingerprint + cooldown

**Layer 2**: `AlertManager._deduplication_engine` (redundant)
- Located in `app/alerting/alert_manager.py`
- Checks deduplication again on `send_alert()`
- **This is redundant** — DecisionEngine already processed deduplication

### 5.2 Fingerprint Identity

From `app/deduplication/fingerprint.py`:

```python
identity_fields = ("detector", "source", "src_ip", "dst_ip", "dst_port", "username")
```

**Critical invariants**:
- Lifecycle state is NOT part of fingerprint
- Priority is NOT part of fingerprint
- Severity is NOT part of fingerprint
- Contextual confidence is NOT part of fingerprint

### 5.3 Queue Identity

From `app/lifecycle/queue.py`:

```python
# Queue uses alert_id for lookup
self._alerts: dict[UUID, Alert] = {}

# Duplicate alert_id is rejected (returns False)
if alert.alert_id in self._alerts:
    return False
```

**Finding**: Queue uses `alert_id` (UUID), not fingerprint. This is correct — queue is an operational collection, not a deduplication layer.

### 5.4 Deduplication Invariants Preserved

Queue integration does NOT affect:
- Fingerprint computation (unchanged)
- Deduplication logic (unchanged)
- Alert identity (unchanged)
- Lifecycle state (unchanged)

**Invariant**: `Detection identity ≠ Queue identity ≠ Lifecycle state ≠ Priority ≠ Confidence`

## 6. Queue Integration Options

### 6.1 Option A: Queue Before AlertManager

```mermaid
graph LR
    DE[DecisionEngine] --> AQ[AlertQueue]
    AQ --> AM[AlertManager]
    AM --> P[Provider]
```

**Failure behavior**: Queue full → exception propagates to caller
**Replay behavior**: Replay creates separate queue instance
**Complexity**: Medium (requires pipeline changes)
**Backward compatibility**: Breaks existing direct dispatch

### 6.2 Option B: Queue After AlertManager

```mermaid
graph LR
    DE[DecisionEngine] --> AM[AlertManager]
    AM --> AQ[AlertQueue]
    AQ --> P[Provider]
```

**Failure behavior**: Queue full → blocks provider delivery
**Replay behavior**: Queue fills during replay
**Complexity**: High (queue becomes delivery bottleneck)
**Backward compatibility**: Changes dispatch semantics

### 6.3 Option C: Queue Inside AlertManager (RECOMMENDED)

```mermaid
graph LR
    DE[DecisionEngine] --> AM[AlertManager]
    AM --> Q[Queue]
    AM --> P[Provider]
```

**Failure behavior**: Queue full → alert still dispatched to provider
**Replay behavior**: Shared queue instance (singleton)
**Complexity**: Low (only AlertManager modified)
**Backward compatibility**: Fully compatible

### 6.4 Option D: Independent Queue (Current)

```mermaid
graph LR
    DE[DecisionEngine] --> AM[AlertManager]
    AM --> P[Provider]
    AQ[AlertQueue] -.->|unused| X[(dead code)]
```

**Failure behavior**: N/A (not integrated)
**Replay behavior**: N/A (not integrated)
**Complexity**: None (no changes)
**Backward compatibility**: Perfect (no changes)

## 7. Recommended Architecture

### 7.1 Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                    Application._process_event()             │
│                                                             │
│  NormalizedEvent → DecisionEngine → AlertManager           │
│                                      ├── AlertQueue        │
│                                      └── Providers         │
└─────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      AlertManager                            │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐  │
│  │ send_alert() │───▶│ AlertQueue   │───▶│ Providers    │  │
│  │              │    │ .enqueue()   │    │ .send()      │  │
│  └──────────────┘    └──────────────┘    └──────────────┘  │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐                      │
│  │ list_alerts()│◀───│ AlertQueue   │                      │
│  │              │    │ .list()      │                      │
│  └──────────────┘    └──────────────┘                      │
│                                                             │
│  ┌──────────────┐    ┌──────────────┐                      │
│  │ ack_alert()  │◀───│ AlertQueue   │                      │
│  │              │    │ .acknowledge()│                     │
│  └──────────────┘    └──────────────┘                      │
└─────────────────────────────────────────────────────────────┘
```

### 7.2 Implementation Changes

**File**: `app/alerting/alert_manager.py`

```python
class AlertManager:
    def __init__(self, deduplication_engine=None, alert_queue=None):
        self._providers = {}
        self._alert_queue = alert_queue  # New: optional queue
        # ... existing code ...
    
    def send_alert(self, alert):
        # Existing deduplication check
        # ... existing code ...
        
        # New: enqueue to queue (non-blocking)
        if self._alert_queue is not None:
            try:
                self._alert_queue.enqueue(alert)
            except AlertQueueFull:
                # Queue full — still dispatch to providers
                pass
        
        # Existing provider dispatch
        # ... existing code ...
    
    def list_alerts(self, **kwargs):
        """Expose queue's list() for operational views."""
        if self._alert_queue is None:
            return []
        return self._alert_queue.list(**kwargs)
    
    def acknowledge_alert(self, alert_id):
        """Expose queue's acknowledge() for analyst workflow."""
        if self._alert_queue is None:
            raise AlertQueueError("Queue not available")
        return self._alert_queue.acknowledge(alert_id)
    
    def close_alert(self, alert_id):
        """Expose queue's close() for analyst workflow."""
        if self._alert_queue is None:
            raise AlertQueueError("Queue not available")
        return self._alert_queue.close(alert_id)
    
    @property
    def queue_size(self):
        """Expose queue size for statistics."""
        if self._alert_queue is None:
            return 0
        return len(self._alert_queue)
```

**File**: `app/core/application.py`

```python
def _register_services(self):
    # ... existing registrations ...
    
    # New: Register AlertQueue as singleton
    self._container.register_singleton(
        AlertQueue,
        lambda: AlertQueue(max_size=self._config.reliability.alert_queue.max_size)
    )
    
    # New: Wire queue into AlertManager
    self._container.register_singleton(
        AlertManager,
        lambda: AlertManager(
            deduplication_engine=self._container.resolve(AlertDeduplicationEngine),
            alert_queue=self._container.resolve(AlertQueue)
        )
    )
```

**File**: `config/default.yaml`

```yaml
reliability:
  alert_queue:
    max_size: 10000
```

### 7.3 Why This Architecture?

1. **Minimal change**: Only `AlertManager` and `Application` modified
2. **Explicit ownership**: AlertManager owns queue lifecycle
3. **Backward compatible**: Queue is optional parameter
4. **DI integration**: Queue registered as singleton
5. **No pipeline changes**: `Application._process_event()` unchanged
6. **Provider contracts stable**: Providers receive alerts as before

## 8. Queue-Full Behavior

### 8.1 Current Behavior

From `app/lifecycle/queue.py`:

```python
def enqueue(self, alert: Alert) -> bool:
    with self._lock:
        if alert.alert_id in self._alerts:
            return False
        if len(self._alerts) >= self._max_size:
            raise AlertQueueFull(...)
        self._alerts[alert.alert_id] = alert
        return True
```

**Policy**: Reject-newest (raises exception)

### 8.2 Production Integration Strategy

**Recommended**: Queue full should NOT block provider delivery.

```python
def send_alert(self, alert):
    # ... existing deduplication ...
    
    # Enqueue to queue (non-blocking)
    if self._alert_queue is not None:
        try:
            self._alert_queue.enqueue(alert)
        except AlertQueueFull:
            # Queue full — log warning but continue dispatch
            self._logger.warning(
                "Alert queue full, alert %s not queued but will be dispatched",
                alert.alert_id
            )
    
    # Dispatch to providers (always)
    # ... existing code ...
```

**Rationale**:
- Queue is operational view, not delivery bottleneck
- Provider delivery must not be blocked by queue capacity
- Queue full is a monitoring signal, not a failure condition
- Maintains backward compatibility (alerts still delivered)

### 8.3 Alternative Strategies Evaluated

| Strategy | Behavior | Pros | Cons |
|----------|----------|------|------|
| **Reject (current)** | Raise exception | Simple, deterministic | Blocks dispatch if not handled |
| **Drop oldest** | Evict oldest alert | Makes room for new | Loses analyst work |
| **Block** | Wait for space | Guarantees enqueue | Introduces latency |
| **Ignore** | Skip enqueue | Non-blocking | Silent data loss |

**Selected**: Reject with graceful handling (log warning, continue dispatch)

## 9. Replay/Live Behavior

### 9.1 Current Architecture

**Live path**:
```python
# Application._process_event()
decision_engine = self._container.resolve(DecisionEngine)
alert_manager = self._container.resolve(AlertManager)
alert = decision_engine.process_detection_result(result, assessment=assessment)
if alert is not None:
    alert_manager.send_alert(alert)
```

**Replay path**:
```python
# ReplayEngine.__init__()
self._decision_engine = decision_engine  # Optional, passed in

# ReplayEngine._decide_alerts()
alert = self._decision_engine.process_detection_result(result, assessment=assessment)
if alert is not None:
    alerts.append(alert)
    if on_alert:
        on_alert(alert)
```

### 9.2 Key Finding: Separate DecisionEngine Instances

- **Live**: Uses DI-resolved `DecisionEngine` (singleton)
- **Replay**: Can use passed-in `DecisionEngine` or create new instance
- **Queue**: Would be DI-resolved singleton (shared)

### 9.3 Queue Sharing Strategy

**Recommendation**: Queue is shared between live and replay.

**Rationale**:
1. Queue is process-local operational state
2. Replay is for validation/debugging, not production
3. Shared queue provides complete operational view
4. No isolation needed (replay doesn't corrupt live state)

**Implementation**:
```python
# Application._register_services()
self._container.register_singleton(AlertQueue, ...)

# ReplayEngine (if using DI-resolved services)
# Will automatically get shared queue instance
```

### 9.4 Replay Test Considerations

Replay tests should:
1. Use isolated `AlertQueue` instance (via constructor injection)
2. Or clear queue before/after replay
3. Verify replay alerts appear in queue

**Test pattern**:
```python
def test_replay_populates_queue():
    queue = AlertQueue(max_size=100)
    replay = ReplayEngine(
        log_path="test.log",
        decision_engine=DecisionEngine(),
        # ... other services ...
    )
    # Wire queue into AlertManager for this test
    alerts = replay.run()
    assert len(queue) == len(alerts)
```

## 10. Operational Statistics Recommendation

### 10.1 Current Statistics

**AlertManager** already tracks:
- `total_alerts_dispatched`
- `total_delivery_failures`
- `success_rate`

**AlertQueue** currently has:
- `len(queue)` — current size
- `queue.max_size` — capacity

### 10.2 Recommended Statistics

Add to `AlertManager.get_statistics()`:

```python
def get_statistics(self) -> dict[str, Any]:
    stats = {
        "registered_providers": self.provider_count,
        "total_alerts_dispatched": self._total_alerts_dispatched,
        "total_delivery_failures": self._total_delivery_failures,
        "success_rate": self._total_alerts_dispatched / max(1, self._total_alerts_dispatched + self._total_delivery_failures),
    }
    
    # Queue statistics (if available)
    if self._alert_queue is not None:
        stats["queue_size"] = len(self._alert_queue)
        stats["queue_capacity"] = self._alert_queue.max_size
        stats["queue_available"] = self._alert_queue.max_size - len(self._alert_queue)
        
        # Lifecycle counts
        alerts = self._alert_queue.values()
        stats["queue_open"] = sum(1 for a in alerts if a.lifecycle_state == AlertLifecycleState.OPEN)
        stats["queue_acknowledged"] = sum(1 for a in alerts if a.lifecycle_state == AlertLifecycleState.ACKNOWLEDGED)
        stats["queue_closed"] = sum(1 for a in alerts if a.lifecycle_state == AlertLifecycleState.CLOSED)
    
    return stats
```

### 10.3 Complexity Analysis

| Statistic | Complexity | Notes |
|-----------|------------|-------|
| `queue_size` | O(1) | `len(dict)` |
| `queue_capacity` | O(1) | Property access |
| `queue_available` | O(1) | Subtraction |
| `queue_open` | O(n) | Iteration |
| `queue_acknowledged` | O(n) | Iteration |
| `queue_closed` | O(n) | Iteration |

**Total**: O(n) where n = queue size (max 10,000)

**Acceptable**: Statistics are read-only, infrequent, and bounded.

## 11. Provider Boundary

### 11.1 Current Provider Contracts

**ConsoleAlertProvider**:
- Renders alert to console
- No filtering, no sorting
- Pure display logic

**JsonAlertProvider**:
- Serializes alert to JSON
- No filtering, no sorting
- Pure serialization

### 11.2 Queue Integration Impact

**Recommendation**: Providers remain unchanged.

**Rationale**:
1. Providers are render-only (per architecture guardrails)
2. Filtering/sorting handled by `AlertQueue.list()`
3. Queue integration is internal to `AlertManager`
4. Provider contracts stable

### 11.3 Provider Testing

Existing provider tests remain valid:
- `test_console_provider.py` — unchanged
- `test_json_provider.py` — unchanged
- No provider modifications required

## 12. Configuration Recommendation

### 12.1 Current Configuration

From `config/default.yaml`:

```yaml
reliability:
  buffer:
    max_size: 1000
    overflow_policy: "drop_newest"
  retry:
    max_attempts: 3
    initial_delay: 0.1
    max_delay: 5.0
    jitter: false
  deduplication:
    enabled: true
    default_cooldown: 300.0
    max_fingerprints: 10000
```

### 12.2 Recommended Addition

```yaml
reliability:
  alert_queue:
    max_size: 10000
```

### 12.3 Configuration Loading

From `app/models/configuration.py`:

```python
@dataclass
class ReliabilityConfig:
    buffer: BufferConfig
    retry: RetryConfig
    deduplication: DeduplicationConfig
    alert_queue: AlertQueueConfig  # New
```

**Note**: Configuration changes deferred to implementation phase. Research only recommends structure.

## 13. Performance Analysis

### 13.1 Operation Complexity

| Operation | Complexity | Notes |
|-----------|------------|-------|
| `enqueue()` | O(1) | Dict insertion + lock |
| `get()` | O(1) | Dict lookup + lock |
| `list()` | O(n) | Snapshot + filter |
| `list(sort=True)` | O(n log n) | Snapshot + filter + sort |
| `acknowledge()` | O(1) | Dict lookup + transition |
| `close()` | O(1) | Dict lookup + transition |
| `send_alert()` | O(1) | Enqueue + provider dispatch |

### 13.2 Bottleneck Analysis

**No significant bottlenecks identified**:
- Queue operations are O(1) or O(n) with n ≤ 10,000
- Lock contention minimal (single-threaded processing)
- Provider dispatch is the dominant cost (I/O)

### 13.3 Memory Bounds

- Queue: max 10,000 alerts × ~1KB per alert = ~10 MB
- Bounded and explicit
- No unbounded growth possible

## 14. Build/Reuse/Defer Matrix

| Capability | Existing Component | Reuse | Modify | Build | Defer | Reason |
|------------|-------------------|-------|--------|-------|-------|--------|
| AlertQueue | `app/lifecycle/queue.py` | ✓ | | | | Phase 4.7.5C complete |
| AlertManager | `app/alerting/alert_manager.py` | | ✓ | | | Wire queue in |
| DecisionEngine | `app/decision_engine/decision_engine.py` | ✓ | | | | No changes needed |
| DI Container | `app/dependency_injection/container.py` | ✓ | | | | Singleton pattern sufficient |
| filter_alerts | `app/lifecycle/filtering.py` | ✓ | | | | Phase 4.7.5B complete |
| sort_alerts | `app/lifecycle/sorting.py` | ✓ | | | | Phase 4.7.5B complete |
| lifecycle transitions | `app/lifecycle/transition.py` | ✓ | | | | Phase 4.7.5A complete |
| deduplication | `app/deduplication/engine.py` | ✓ | | | | No changes needed |
| providers | `app/alerting/*` | ✓ | | | | No changes needed |
| configuration | `config/default.yaml` | | | | ✓ | Defer to implementation |
| statistics | `app/alerting/alert_manager.py` | | ✓ | | | Extend existing |
| replay integration | `app/replay/replay_engine.py` | | | | ✓ | Defer to implementation |

## 15. Test Plan

### 15.1 DI Tests

```python
class TestDIIntegration:
    def test_queue_registered_in_container(self, app: Application):
        """Queue should be registered as singleton."""
        assert app.container.is_registered(AlertQueue)
    
    def test_queue_singleton_lifetime(self, app: Application):
        """Queue should be same instance when resolved multiple times."""
        q1 = app.container.resolve(AlertQueue)
        q2 = app.container.resolve(AlertQueue)
        assert q1 is q2
    
    def test_alert_manager_has_queue(self, app: Application):
        """AlertManager should have queue injected."""
        am = app.container.resolve(AlertManager)
        assert am._alert_queue is not None
    
    def test_queue_capacity_from_config(self, app: Application):
        """Queue max_size should come from configuration."""
        q = app.container.resolve(AlertQueue)
        assert q.max_size == app.config.reliability.alert_queue.max_size
```

### 15.2 Runtime Integration Tests

```python
class TestRuntimeIntegration:
    def test_alert_reaches_queue(self, app: Application, mock_provider: MockAlertProvider):
        """Generated alert should reach both queue and provider."""
        # Trigger detection
        event = _make_deterministic_event()
        app._event_queue.put(event)
        
        # Wait for processing
        time.sleep(0.5)
        
        # Verify provider received alert
        assert len(mock_provider.received_alerts) >= 1
        
        # Verify queue has alert
        queue = app.container.resolve(AlertQueue)
        alert = mock_provider.received_alerts[0]
        assert queue.get(alert.alert_id) is not None
    
    def test_alert_reaches_provider(self, app: Application, mock_provider: MockAlertProvider):
        """Generated alert should reach provider."""
        # ... same as above ...
        assert len(mock_provider.received_alerts) >= 1
    
    def test_queue_does_not_alter_identity(self, app: Application, mock_provider: MockAlertProvider):
        """Queue operations should not alter alert fingerprint."""
        # ... trigger alert ...
        queue = app.container.resolve(AlertQueue)
        alert = mock_provider.received_alerts[0]
        
        # Get from queue
        queued = queue.get(alert.alert_id)
        
        # Fingerprints should match
        fp = AlertFingerprint(FingerprintConfig())
        assert fp.create(alert) == fp.create(queued)
```

### 15.3 Capacity Tests

```python
class TestCapacity:
    def test_queue_full_behavior(self, app: Application):
        """Queue full should not block provider delivery."""
        # Fill queue
        queue = app.container.resolve(AlertQueue)
        for i in range(queue.max_size):
            alert = make_alert(title=f"Fill{i}")
            queue.enqueue(alert)
        
        assert len(queue) == queue.max_size
        
        # Trigger new alert
        app._event_queue.put(_make_deterministic_event())
        time.sleep(0.5)
        
        # Alert should still be dispatched (queue full handled gracefully)
        # Verify no exception raised
```

### 15.4 Lifecycle Tests

```python
class TestLifecycle:
    def test_acknowledge_through_queue(self, app: Application):
        """Acknowledge should work through AlertManager."""
        queue = app.container.resolve(AlertQueue)
        am = app.container.resolve(AlertManager)
        
        # Enqueue alert
        alert = make_alert()
        queue.enqueue(alert)
        
        # Acknowledge through manager
        result = am.acknowledge_alert(alert.alert_id)
        
        assert result.lifecycle_state == AlertLifecycleState.ACKNOWLEDGED
    
    def test_close_through_queue(self, app: Application):
        """Close should work through AlertManager."""
        # ... similar test ...
```

### 15.5 Replay Tests

```python
class TestReplayIntegration:
    def test_replay_populates_queue(self):
        """Replay should populate shared queue."""
        queue = AlertQueue(max_size=100)
        am = AlertManager(alert_queue=queue)
        
        replay = ReplayEngine(
            log_path="test.log",
            decision_engine=DecisionEngine(),
            # ... other services ...
        )
        
        alerts = replay.run()
        
        assert len(queue) == len(alerts)
```

### 15.6 Regression Tests

Run full test suite:
```bash
.venv/bin/pytest -q
```

Expected: 901 existing tests pass + new integration tests.

## 16. Acceptance Criteria

1. **DI ownership explicit**: `AlertQueue` registered as singleton in `ServiceContainer`
2. **Queue ownership explicit**: `AlertManager` owns queue instance (injected via constructor)
3. **No second deduplication**: Queue uses `alert_id`, not fingerprint
4. **Queue identity remains `alert_id`**: No fingerprint-based lookup in queue
5. **Fingerprint semantics unchanged**: Fingerprint computation unchanged
6. **Provider contracts stable**: Providers receive alerts as before
7. **Queue capacity bounded**: `max_size` from configuration, default 10,000
8. **Queue-full behavior deterministic**: Exception raised, logged, dispatch continues
9. **Lifecycle operations delegated**: `acknowledge()`/`close()` use `transition_lifecycle()`
10. **Filtering/sorting reuse 4.7.5B**: `list()` delegates to `filter_alerts()`/`sort_alerts()`
11. **Live/replay semantics equivalent**: Both use same queue instance
12. **No database/persistence**: Queue remains in-memory
13. **No background workers**: No async delivery introduced
14. **No notifications**: No alert notifications introduced
15. **Existing tests green**: 901 existing tests pass
16. **Integration tests cover production boundary**: New tests verify queue + provider delivery

## 17. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation |
|------|-----------|--------|------------|
| Queue full blocks dispatch | Medium | High | Catch exception, log warning, continue |
| DI registration order issues | Low | Medium | Register queue before AlertManager |
| Replay test isolation | Medium | Low | Use constructor injection for queue |
| Backward compatibility break | Low | High | Queue is optional parameter |
| Thread safety issues | Low | Medium | RLock already in queue, single-threaded processing |

## 18. Explicit Non-Goals

Phase 4.7.6 does NOT implement:
- Persistence/database for queue
- Priority-aware eviction
- Case management
- Analyst assignment
- Notifications
- REST APIs
- Dashboards/UI
- ML/LLM ranking
- New threat intelligence
- Asset criticality
- Entity risk scoring
- New detectors
- Additional lifecycle states
- Configuration system changes (deferred)
- Replay-specific queue isolation (deferred)

## 19. Implementation Sequence

### Step 1: AlertManager Modification
- Add `alert_queue` parameter to `__init__()`
- Call `queue.enqueue()` in `send_alert()` (with exception handling)
- Add `list_alerts()`, `acknowledge_alert()`, `close_alert()` methods
- Add queue statistics to `get_statistics()`

### Step 2: Application Registration
- Register `AlertQueue` as singleton in `_register_services()`
- Wire queue into `AlertManager` constructor

### Step 3: Configuration
- Add `alert_queue.max_size` to `AppConfiguration`
- Add to `default.yaml`

### Step 4: Tests
- DI registration tests
- Runtime integration tests
- Capacity tests
- Lifecycle tests
- Replay integration tests
- Regression suite

### Step 5: Validation
```bash
.venv/bin/python -m compileall -q app tests main.py
.venv/bin/pytest -q
.venv/bin/python main.py validate-config
.venv/bin/python main.py health
git diff --check
```

## 20. Final Recommendation

**Implement Option C: Queue Inside AlertManager**

This is the smallest safe change that:
- Provides explicit DI ownership
- Maintains live/replay parity
- Preserves all existing invariants
- Adds minimal operational statistics
- Does not alter provider contracts
- Does not require pipeline changes
- Is fully backward compatible

**Key design decisions**:
1. Queue is singleton, registered in DI
2. Queue is injected into AlertManager
3. Queue full exceptions are caught and logged (dispatch continues)
4. Queue is shared between live and replay
5. Statistics are O(n) but bounded and infrequent

**Next phase**: Phase 4.7.7 — Implementation

---

## 21. Validation Results

Research-only phase — no code changes made.

```bash
$ .venv/bin/python -m compileall -q app tests main.py
✓ No syntax errors

$ .venv/bin/pytest -q
901 passed in 2.34s

$ .venv/bin/python main.py validate-config
Configuration valid: /home/arch/Projects/Threat_Hunter/config/default.yaml

$ .venv/bin/python main.py health
=== Threat Hunter System Status ===
Overall Status: HEALTHY
...

$ git diff --check
✓ No whitespace errors
```

All existing tests pass. No production code modified. Research report only.

## Related Documents

- [[Architecture]]
- [[PHASE4.7.6_REPORT]]
- [[CURRENT_STATE]]
- [[ARCHITECTURE_GUARDRAILS]]
