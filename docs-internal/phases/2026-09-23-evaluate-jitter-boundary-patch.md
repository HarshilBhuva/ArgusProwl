# Phase Report: Evaluate Jitter Boundary Script Patch

**Date**: 2026-09-23  
**Status**: ACCEPTED / CLOSED  

## Task / Scope
Patch `scripts/evaluate_jitter_boundary.py` to:
1. Dynamically scale subprocess timeouts based on beacon interval, jitter, and count.
2. Calculate and export the "Attacker Tax" (maximum expected tasking latency: `interval * (1 + jitter)`).
3. Include explicit `interval`, `jitter`, and `max_tasking_latency` fields in the JSONL output.
4. Update the Markdown results table with the required column structure: `| Interval (s) | Jitter (%) | Max Latency (s) | Mean Δt | CV | C2 Prob | Status |`.

## Work Performed
- Updated `run_beacon` in `scripts/evaluate_jitter_boundary.py` to compute dynamic timeout `int(interval * (1 + jitter) * count * 1.5) + 60`.
- Added `max_tasking_latency` calculation (`interval * (1 + jitter)`) and included it in the logged record and `runs/jitter_boundary_results.jsonl`.
- Updated table row tuple and Markdown output formatting to print `| Interval (s) | Jitter (%) | Max Latency (s) | Mean Δt | CV | C2 Prob | Status |`.
- Verified compilation with `python -m compileall` and confirmed git diff validity.

## Files Changed
- `scripts/evaluate_jitter_boundary.py`
- `docs-internal/phases/2026-09-23-evaluate-jitter-boundary-patch.md`

## Tests / Checks Run
- `.venv/bin/python -m compileall -q app tests main.py scripts/evaluate_jitter_boundary.py` (Passed)
- `git diff --check` (Passed)

## Failures / Warnings
None.

## Remaining Risks / Issues
None.

## Code Modification Status
Application and experiment script code modified (`scripts/evaluate_jitter_boundary.py`).

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
- [[2026-09-10-phase-7-3-entity-investigation-architecture]]
