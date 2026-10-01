# TLS Flow Feature Extractor and C2 Model Training

## Task/Scope
Implement the TLS flow feature extractor and ML model training script for
detecting TLS 1.3 / ECH C2 beaconing: `app/feature_engineering/tls_flow_extractor.py`
and `scripts/train_c2_model.py`.

## Work Performed
- `TLSFlowFeatureExtractor.extract_features_from_clickhouse` queries
  `argusprowl.raw_zeek_ssl` over a bounded lookback and aggregates one row per
  `(id_orig_h, id_resp_h)` with the requested features: counts, duration mean
  and population stddev, byte averages, `byte_ratio = avg_orig / (avg_resp + 1)`,
  inter-arrival mean/std/CV, `has_sni`, `is_tls13`.
- The ClickHouse client is duck-typed (`query(sql) -> rows`); no client library
  exists in the repo, so none was introduced.
- Version matching covers Zeek's native `"1.3"` spelling (per
  `scripts/init_clickhouse_zeek.sql`) as well as `"TLSv13"`.
- Zero-division guarded for the byte ratio (`+1`), the coefficient of variation
  (zero mean returns 0), and single-connection pairs (no interval exists).
- `scripts/train_c2_model.py` generates synthetic beacon vs benign rows, trains
  a `RandomForestClassifier`, prints accuracy, precision, recall, F1 and the
  confusion matrix, and saves `models/c2_tls_detector.joblib`.
- Added `pandas`, `numpy`, `scikit-learn`, `joblib` to `pyproject.toml`
  dependencies, since none were previously declared.

## Files Changed
- `app/feature_engineering/tls_flow_extractor.py` (new)
- `scripts/train_c2_model.py` (new)
- `pyproject.toml` (dependencies)
- `models/c2_tls_detector.joblib` (generated artifact)
- `docs-internal/tls-flow-extractor-c2-training.md` (this report)

## Tests/Checks Run
- `.venv/bin/python scripts/train_c2_model.py` — trained and saved the model.
  Hold-out (20% stratified): accuracy 1.0000, precision 1.0000, recall 1.0000,
  F1 1.0000, confusion matrix [[200, 0], [0, 200]].
- Manual extractor check against a fake client: pair aggregation, byte ratio
  with zero `resp_bytes`, zero CV for identical timestamps, empty window
  column schema, rejection of a non-positive window. Passed.
- `.venv/bin/python -m compileall -q app tests main.py` — passed.
- `.venv/bin/pytest -q` — first run: 2531 passed, 1 failed
  (`test_e2e_correlation_repeated_observations_produce_detection`). Isolated,
  that test passes on the unmodified tree and with these changes applied;
  the full rerun passed 2532 tests. Treated as pre-existing and order-dependent.
- `.venv/bin/python main.py validate-config` — configuration valid.
- `.venv/bin/python main.py health` — overall status HEALTHY.
- `git diff --check` — only finding is trailing whitespace in
  `app/detection/base_detector.py`, which predates this task.

## Failures/Warnings
- Training metrics are a perfect 1.0 because the synthetic classes are drawn
  from well-separated distributions. That validates the pipeline, not real
  detector performance.

## Remaining Risks/Issues
- The extractor uses the raw table's `version` column, whose Zeek spelling
  (`"1.3"`) differs from the spec's `"TLSv13"` example; both are matched, but a
  pipeline that rewrites versions differently would drop `is_tls13` to 0.
- `has_sni` and `is_tls13` are pair-level flags (any connection in the group).
  Pairs mixing TLS 1.3 and 1.2 traffic are marked `is_tls13 = 1`.
- No clickhouse client dependency was added; callers must supply their own.
- The generated `models/c2_tls_detector.joblib` is a binary artifact from
  synthetic data and should not be treated as a production detector.

## Final Verdict
ACCEPTED / CLOSED

## Code Modification Status
Application code was modified: new module
`app/feature_engineering/tls_flow_extractor.py`, new script
`scripts/train_c2_model.py`, and dependency additions in `pyproject.toml`.
No existing detection, ingestion, or pipeline code was changed.

## Related Documents

- [[PHASE2_IMPLEMENTATION]]
