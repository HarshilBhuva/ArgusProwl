# Phase 7.2 — Lifecycle Durability Hardening

## TODO — Fix only the lifecycle persistence contract

* Read `AGENTS.md` and the existing Phase 7.2 implementation before changing anything.
* Preserve the existing alert-detail endpoint, frontend detail page, ATT&CK representation, and overall architecture.

### Lifecycle persistence

* Remove the current **fire-and-forget / best-effort** persistence behavior from acknowledge/close.
* When persistence is enabled:

  * transition the queue state;
  * synchronously attempt the corresponding persistence lifecycle update;
  * determine the actual persistence result before returning the HTTP response.
* Do not claim an operation is durable unless persistence actually succeeded.
* Reuse the existing persistence status vocabulary:

  * `AVAILABLE`
  * `EMPTY`
  * `UNAVAILABLE`
  * `DEGRADED`
* Do not introduce a second ad-hoc status system such as `persisted` / `transient`.

### Failure semantics

* Define and implement deterministic behavior when persistence is enabled but `update_lifecycle()` fails.
* Do not silently swallow the failure.
* The HTTP response must make it unambiguous that the lifecycle change was not durably persisted.
* Prefer an appropriate non-2xx response for a failed persistence mutation unless the existing API architecture provides a stronger established convention.
* Preserve correct behavior when persistence is disabled/unavailable according to the existing repository semantics.

### Consistency/crash window

* Document the actual ordering and unavoidable consistency window.
* Do not claim transactional durability.
* Correct the previous inaccurate statement that in-memory queue state survives restart.
* Explicitly state what happens after a crash before/after persistence succeeds.

### DI verification

* Verify the actual `AlertPersistence` dependency wiring.
* Confirm that the lifecycle route and alert search/detail paths use the expected shared persistence instance.
* Fix DI only if the current wiring prevents correct persistence behavior.
* Do not perform unrelated dependency or architecture changes.

### Tests

Add targeted backend tests for:

* successful acknowledge persistence;
* successful close persistence;
* persistence update failure;
* HTTP behavior when persistence fails;
* deterministic GET behavior after a failed mutation;
* persistence-disabled behavior;
* existing valid/invalid lifecycle transitions;
* persistence DI/shared-instance behavior if relevant.

Run only relevant checks:

* Phase 7.2 lifecycle/detail tests;
* API tests;
* existing lifecycle/persistence regression tests;
* compile/config/health if relevant;
* `git diff --check`.

Do not rerun the entire historical suite merely to establish a baseline.

### Reporting

* Update/create the required report at:
  `docs-internal/YYYY-MM-DD-<task-name>.md`
* Report the exact tests/checks actually run.
* Report failures/warnings honestly.
* Explicitly document lifecycle persistence and crash-window semantics.
* Do not claim Phase 7.2 is closed unless all requirements above are actually satisfied.

### Hard stop

* Do not modify the frontend unless a backend contract change requires a minimal type/client adjustment.
* Do not add annotations, InvestigationContext APIs, authentication/RBAC, suppression, ATT&CK mapping logic, or Phase 7.3 functionality.
* Do not perform unrelated cleanup.

## Related Documents

- [[Architecture]]
