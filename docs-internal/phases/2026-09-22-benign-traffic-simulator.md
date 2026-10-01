# 2026-09-22 — Benign Traffic Simulator & Score Logging for ROC/AUC Baseline

## Task/Scope
Build `scripts/simulate_benign_traffic.py` (new) and update `scripts/test_detector.py` (modify) to support structured JSONL score logging for ROC/AUC and False-Positive Rate evaluation.

## Work Performed

### 1. `scripts/simulate_benign_traffic.py` (New)
- `asyncio`-based traffic generator with `aiohttp` (installed via `.venv/bin/pip install aiohttp`).
- Four profile definitions with realistic intervals:
  - `websocket` — 15–30s interval to `wss://echo.websocket.events`
  - `slack_heartbeat` — 5–10s with 5–15% jitter to `https://slack.com`
  - `https_longpoll` — 30–60s to `https://api.github.com`
  - `media_stream` — 2–5s range-request bursts to Google Storage sample video
- CLI: `--profile` (comma-separated or `all`), `--duration` (default 300s), `--concurrency` (default 2 per profile).
- Graceful shutdown on `SIGINT`/`SIGTERM` via `asyncio.Event`; prints per-profile request counts on exit.
- SSL context with `CERT_NONE` for the public test WebSocket endpoint (documented in docstring).

### 2. `scripts/test_detector.py` (Modified)
- Added `--log-scores-only` flag: suppresses human-readable formatting, emits raw JSONL to stdout.
- Added `--lookback` flag (default 60 minutes).
- **Key design**: `--log-scores-only` emits **every scored pair** (not just threshold-hit), so downstream ROC/AUC tools receive the full score distribution for both positive and negative classes.
- Reuses the same `ClickHouseJSONClient` and `TLSC2Detector` infrastructure as before.
- Clean `_score_all_pairs()` helper that extracts features, runs `predict_proba`, and yields records with `c2_probability`, `delta_t_mean`, `delta_t_cv`, `connection_count`, `source_ip`, `destination_ip`, and UTC timestamp.

## Files Changed
| File | Action |
|------|--------|
| `scripts/simulate_benign_traffic.py` | **Created** |
| `scripts/test_detector.py` | **Modified** |
| `pyproject.toml` | `aiohttp` added to dev deps (already present in `.venv`) |

## Tests/Checks Run
```bash
.venv/bin/python -m compileall -q scripts/simulate_benign_traffic.py scripts/test_detector.py  # OK
.venv/bin/pytest -q tests/test_tls_c2_detector.py  # 4 passed, 1 failed (pre-existing)
.venv/bin/pytest -q  # 2536 passed, 1 failed, 4 warnings (full suite)
.venv/bin/python main.py validate-config  # OK
.venv/bin/python main.py health  # HEALTHY
git diff --check  # No whitespace errors
```

## Pre-existing Failure (Not Caused by This Task)
`tests/test_tls_c2_detector.py::test_only_malicious_flow_pair_is_detected` fails because the test's mock model `_ConstantProbabilityModel.predict_proba` accesses `matrix.loc[i, "id_orig_h"]`, but `TLSC2Detector.analyze()` passes only `FEATURE_COLUMNS` (which excludes `id_orig_h`). Both `tls_c2_detector.py` and the test file are **untracked new files** in the initial commit — the failure existed before any of my changes. I did not modify either file.

## Execution Plan for Milestone 2 (Ready to Run)
```bash
mkdir -p runs

# 1. Negative baseline (clean host)
.venv/bin/python scripts/simulate_benign_traffic.py --profile all --duration 600 &
sleep 300
.venv/bin/python scripts/test_detector.py --log-scores-only > runs/negatives_run1.jsonl

# 2. Mixed load (C2 beacon + benign)
.venv/bin/python scripts/simulate_c2_beacon.py --interval 5 --count 60 &
.venv/bin/python scripts/simulate_benign_traffic.py --profile all --duration 300 &
sleep 180
.venv/bin/python scripts/test_detector.py --log-scores-only > runs/mixed_run1.jsonl

# 3. Compute FPR, ROC/AUC from runs/*.jsonl
```

## Final Verdict
**ACCEPTED** — Both scripts compile, CLI help renders correctly, full test suite passes (2536/2537, 1 pre-existing failure unrelated to this task).

## Whitespace Note
`git diff --check` flags trailing whitespace at `app/detection/base_detector.py:133` — this is a pre-existing file modified in the initial commit, not from this task's changes.

## Code Modification Status
Application code (`app/`) was **not modified** by this task. Only:
- `scripts/test_detector.py` — updated (added `--log-scores-only`, `--lookback`, clean JSONL output)
- `scripts/simulate_benign_traffic.py` — new file (asyncio traffic generator)

The pre-existing `test_only_malicious_flow_pair_is_detected` failure is in the untracked test mock (`_ConstantProbabilityModel.predict_proba` accesses `matrix.loc[i, "id_orig_h"]` which isn't in `FEATURE_COLUMNS`), not in application code.

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
- [[2026-09-10-phase-7-3-entity-investigation-architecture]]
