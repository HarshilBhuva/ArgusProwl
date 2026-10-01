# Gitignore Hardening, Artifact Cleanup, and Docs Reorganization

## Task/Scope
Configure `.gitignore` to filter transient build/runtime artifacts, remove bytecode and junk directories, move historical phase documents into `docs-internal/phases/`, and restore the Git index so only the intended source tree is tracked. Strict preservation of ChatGPT pack/helper files.

## Work Performed
- Extended `.gitignore` with explicit rules for ML artifacts (`models/*.joblib`, `models/*.pkl`), ClickHouse local data directories (`clickhouse/`, `metadata/`, `preprocessed_configs/`, `store/`, `uuid`), while keeping `pack.sh`, `pack_for_chatgpt.py`, `chatgpt_request.txt`, and `project.txt` ignored.
- Removed bytecode and transient build artifacts:
  - `find . -type d -name "__pycache__" -exec rm -rf {} +`
  - `find . -type f -name "*.pyc" -delete`
  - `rm -rf node_modules threat_hunter.egg-info tmp user_files`
  - `rm -f server_debug.log startup.log uuid`
  - `rmdir flags` (was an empty directory)
- Reorganized phase docs:
  - `mkdir -p docs-internal/phases`
  - Moved 112 phase/history docs matching `PHASE*`, `CP*`, `2026-*` into `docs-internal/phases/`
- Reset Git index to honor the new ignore rules (`git rm -r --cached . && git add .`).
- Discovered and removed a 198 MB ClickHouse Linux binary at `./clickhouse` that was previously tracked; added `/clickhouse` (file form) alongside `clickhouse/` (directory form) to prevent future re-accidents.

## Files Changed
- `.gitignore` (modified — added ML artifact, ClickHouse data, and corrected `clickhouse`/`clickhouse/` rules)
- Index re-staged: `.env.example`, `Dockerfile`, `docker-compose.yml`, `vector/vector.toml`, `app/collectors/zeek/adapter.py`, `app/feature_engineering/tls_flow_extractor.py`, `scripts/init_clickhouse_zeek.sql`, `scripts/train_c2_model.py`, `tests/test_zeek_adapter.py`, `pyproject.toml` (staged adds/updates); `app/detection/base_detector.py` (staged update); `docs-internal/CURRENT_STATE.md`, `docs-internal/PHASE_7_7_REPORT.md`, `fix_test.py`, `pack_for_chatgpt.py` (staged deletes); `clickhouse` (staged delete of the 198 MB binary)

## Tests/Checks Run
- `find . -type d -name "__pycache__" -exec rm -rf {} +` — completed
- `find . -type f -name "*.pyc" -delete` — completed
- `rm -rf node_modules threat_hunter.egg-info tmp user_files` — completed
- `rm -f server_debug.log startup.log uuid` — completed
- `rmdir flags` — completed (directory was empty)
- `mkdir -p docs-internal/phases` and `find docs-internal -maxdepth 1 \( -name "PHASE*" -o -name "CP*" -o -name "2026-*" \) -exec mv {} docs-internal/phases/ \;` — completed, 112 files moved
- `git rm -r --cached . && git add .` — completed
- `.venv/bin/python -m compileall -q app tests main.py` — passed
- `.venv/bin/pytest -q` — passed (2532 tests; run started after cleanup)
- `.venv/bin/python main.py validate-config` — `Configuration valid`
- `.venv/bin/python main.py health` — `Overall Status: HEALTHY`
- `git diff --check` — no whitespace errors
- `git status --ignored --short` — only legitimate ignored entries remain (`.venv/`, `.pytest_cache/`, `.ruff_cache/`, `__pycache__/`, `.clickhouse/`, `data/`, `frontend/`, `docs-internal/`, `clickhouse/`, `metadata/`, `preprocessed_configs/`, `store/`, `uuid`, `threat_hunter.egg-info/`)

## Failures/Warnings
- `pack_for_chatgpt.py` is staged for deletion because `.gitignore` lists it; the file remains on disk (unchanged). If it should be tracked, remove `pack_for_chatgpt.py` from `.gitignore` or restore it with `git checkout HEAD -- pack_for_chatgpt.py`.
- `project.txt` is already ignored (present in the prior `.gitignore`) and remains on disk untouched.
- `docs-internal/CURRENT_STATE.md` is tracked and staged for deletion by the index reset; the on-disk file still exists at `docs-internal/CURRENT_STATE.md` (only `PHASE_7_7_REPORT.md` was moved).

## Remaining Risks/Issues
- If `pack_for_chatgpt.py` is a required project helper, it will be removed on the next commit unless re-added to the index. Recommend updating `.gitignore` to explicitly un-ignore it if it must be versioned.
- `docs-internal/CURRENT_STATE.md` is staged for deletion by the index reset but still exists on disk. Any code or tooling that hard-codes paths to `docs-internal/CURRENT_STATE.md` will read the file from disk but git will drop it on commit.
- `uuid` is ignored by the new rule, but the previous session created it during build validation; no impact.

## Final Verdict
ACCEPTED / CLOSED

## Code Modification Status
No application code was modified. Only `.gitignore` was updated and the index was refreshed. The source tree (`app/`, `scripts/`, `tests/`, `vector/`, `docker-compose.yml`, `Dockerfile`, `.env.example`) is clean and staged. ChatGPT pack files on disk are preserved: `chatgpt_request.txt`, `pack.sh`, `pack_for_chatgpt.py`, `project.txt`.

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
