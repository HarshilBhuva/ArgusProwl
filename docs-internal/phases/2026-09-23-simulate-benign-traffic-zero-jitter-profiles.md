# Phase Report: Benign Traffic Simulator Zero-Jitter Profiles

**Date**: 2026-09-23  
**Status**: ACCEPTED / CLOSED  

## Task / Scope
Add zero-jitter automated machine telemetry profiles to `scripts/simulate_benign_traffic.py`:
1. `ntp_sync`: Simulates rigid time synchronization polling (interval: 64s, jitter: 0.0%).
2. `metrics_scrape`: Simulates Prometheus/Zabbix agent scraping (interval: 15s, jitter: 0.0%).
3. `dns_keepalive`: Simulates rigid DoH keepalives (interval: 5s, jitter: 0.0%).
4. Update `--profile` CLI argument parser to accept the new options and include them in `all`.

## Work Performed
- Added target endpoints in `_TARGETS` (`ntp_sync`: `https://time.cloudflare.com`, `metrics_scrape`: `https://cloudflare.com/cdn-cgi/trace`, `dns_keepalive`: `https://1.1.1.1/dns-query`).
- Configured exact interval ranges in `_INTERVAL_RANGES`: `ntp_sync: (64.0, 64.0)`, `metrics_scrape: (15.0, 15.0)`, `dns_keepalive: (5.0, 5.0)`.
- Implemented `_worker_ntp_sync`, `_worker_metrics_scrape`, and `_worker_dns_keepalive` using async `aiohttp` over TLS.
- Registered the new workers in `_WORKER_MAP` and updated `--profile` help text.

## Files Changed
- `scripts/simulate_benign_traffic.py`
- `[REDACTED].md`

## Tests / Checks Run
- `.venv/bin/python -m compileall -q app tests main.py scripts/simulate_benign_traffic.py` (Passed)
- `git diff --check` (Passed)
- `.venv/bin/pytest tests/test_tls_c2_detector.py` (Passed)
- `.venv/bin/python main.py validate-config` (Passed)
- `.venv/bin/python main.py health` (Passed)

## Failures / Warnings
None.

## Remaining Risks / Issues
None.

## Code Modification Status
Simulation script code modified (`scripts/simulate_benign_traffic.py`).

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
