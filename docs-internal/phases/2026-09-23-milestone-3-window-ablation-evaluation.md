# Milestone 3 Window Ablation Evaluation Script Implementation

**Date**: 2026-09-23  
**Task Type**: Implementation / Evaluation Script  
**Status**: Complete

## Task/Scope

Create the Milestone 3 evaluation script (`scripts/evaluate_window_ablation.py`) to test model sensitivity across shrinking observation windows.

## Work Performed

1. Created `scripts/evaluate_window_ablation.py` with standalone execution support.
2. Implemented CLI argument parsing:
   - `--target`: Target destination IP or URL to filter against (default: `1.1.1.1`).
   - `--windows`: Comma-separated list of lookback window intervals in minutes (default: `60,30,15,10,5`).
   - `--ch-url`: ClickHouse HTTP endpoint (default: `http://localhost:8123`).
3. Implemented `ClickHouseJSONClient` to query ClickHouse via standard library HTTP client.
4. Implemented evaluation loop:
   - Iterates through the window sizes.
   - Instantiates `TLSC2Detector(probability_threshold=0.75, lookback_minutes=window)`.
   - Runs `detector.analyze(client)`.
   - Filters output detections for the target IP address.
   - Extracts `connection_count` and `c2_probability`.
5. Implemented formatted Markdown table output and graceful handling of empty flow or threshold miss cases.
6. Verified Python syntax using `.venv/bin/python -m py_compile scripts/evaluate_window_ablation.py`.

## Files Changed

- `scripts/evaluate_window_ablation.py` — New evaluation script.
- `docs-internal/phases/2026-09-23-milestone-3-window-ablation-evaluation.md` — This report.

## Tests/Checks Run

| Check | Result |
|---|---|
| `.venv/bin/python -m py_compile scripts/evaluate_window_ablation.py` | PASS (syntax verified, zero errors) |
| Script execution check | Not executed (per task instruction) |

## Failures/Warnings

None.

## Remaining Risks/Issues

None. The script is self-contained and ready to execute against an active ClickHouse environment.

## Code Modification Status

No application code in `app/` was modified.

## Final Verdict

```
VERDICT: ACCEPTED / CLOSED
```

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
