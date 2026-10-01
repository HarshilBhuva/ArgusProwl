# Phase Report: Loopback Capture Fix & Preflight Check

**Date:** 2026-09-27  
**Verdict:** ACCEPTED

---

## Task/Scope

Fix the Zeek packet capture pipeline so synthetic C2 beacon traffic (sent to `127.0.0.1:4443`) is captured and ingested into ClickHouse. Revert wlan0 auto-detection from all evaluation scripts. Add a pre-flight ClickHouse verification step to the evaluation harnesses.

---

## Work Performed

1. **Zeek interface fix** — Changed Zeek capture interface from `wlan0` to `lo`:
   - `.env`: `ZEEK_INTERFACE=wlan0` → `ZEEK_INTERFACE=lo` (this was overriding the compose default)
   - `docker-compose.yml`: default changed to `${ZEEK_INTERFACE:-lo}`
   - Zeek container recreated and confirmed running with `-i lo`

2. **Scripts reverted to hardcoded 127.0.0.1** — Removed all `_get_wlan0_ip()` subprocess auto-detection:
   - `scripts/simulate_c2_beacon.py`: `_DEFAULT_C2_TARGET = "https://127.0.0.1:4443"`, echo server host hardcoded to `"127.0.0.1"`
   - `scripts/evaluate_jitter_boundary.py`: `_DEFAULT_TARGET = "https://127.0.0.1:4443"`
   - `scripts/evaluate_window_ablation.py`: `--target` default `"127.0.0.1"`

3. **Preflight check** — Created/fixed `scripts/simulate_preflight.py`:
   - `preflight_check(client, target_ip, timeout=30)` polls `argusprowl.raw_zeek_ssl WHERE id_resp_h = '<ip>'`
   - Fixed column name: `id.resp_h` → `id_resp_h` (ClickHouse schema uses underscores)
   - Fixed database: queries now target `argusprowl.raw_zeek_ssl` not `default.raw_zeek_ssl`
   - Wired into both `evaluate_jitter_boundary.py` and `evaluate_window_ablation.py` — exits with error if no data found before sweep begins

4. **Test fixes** — Two pre-existing failures in `tests/test_tls_c2_detector.py` caused by newer `FEATURE_COLUMNS` entries:
   - `_RecordingExtractor.extract_features_from_clickhouse` updated to accept `start_time`/`end_time` kwargs
   - `_feature_row` updated to include `sni_entropy=0.0` and `ja3_homogeneity=1.0`
   - `_result_for_row` in `tls_c2_detector.py` updated to include `sni_entropy` and `ja3_homogeneity` in the `stats` dict (so all `FEATURE_COLUMNS` appear in evidence)

---

## Files Changed

| File | Change |
|---|---|
| `.env` | `ZEEK_INTERFACE=wlan0` → `lo` |
| `docker-compose.yml` | zeek command default `wlan0` → `lo` |
| `scripts/simulate_c2_beacon.py` | Removed wlan0 detection; hardcoded `127.0.0.1` |
| `scripts/evaluate_jitter_boundary.py` | Hardcoded target; added preflight import and call |
| `scripts/evaluate_window_ablation.py` | Hardcoded target; added preflight import and call |
| `scripts/simulate_preflight.py` | Created/fixed: correct DB, correct column name |
| `app/detection/detectors/tls_c2_detector.py` | Added `sni_entropy`, `ja3_homogeneity` to `stats` dict |
| `tests/test_tls_c2_detector.py` | Updated mock extractor signature and feature row |

---

## Tests/Checks Run

**Compile check:**
```
.venv/bin/python -m compileall -q app tests main.py
# No output — clean
```

**Change-scoped tests** (changed files: `tls_c2_detector.py`, `test_tls_c2_detector.py`):
```
.venv/bin/pytest tests/test_tls_c2_detector.py -q
# 5 passed in 0.87s
```

**Live preflight verification:**
```python
from scripts.evaluate_window_ablation import ClickHouseJSONClient
from scripts.simulate_preflight import preflight_check
client = ClickHouseJSONClient(url='http://localhost:8123')
preflight_check(client, '127.0.0.1', timeout=10)
# INFO: Pre-flight check passed: Found 3 records for 127.0.0.1 in ClickHouse.
# True
```

**ClickHouse record count:**
```
SELECT count() FROM argusprowl.raw_zeek_ssl WHERE id_resp_h = '127.0.0.1'
# 3
```

---

## Failures/Warnings

- None after fixes. The two pre-existing test failures (`start_time` kwarg, missing feature columns) were both caused by schema drift in `FEATURE_COLUMNS` that had not been reflected in the test mock.

---

## Remaining Risks/Issues

- The 3 records currently in `raw_zeek_ssl` for `127.0.0.1` are from a 3-beacon test run. A full jitter boundary sweep (18 combinations × 20 beacons) will generate much more data; the preflight timeout of 60s should be sufficient but may need tuning if Vector flush is slow.
- `evaluate_jitter_boundary.py` parses target IP with `re.search(r"//([^/:]+)", args.target)` inline in `main()` — this works but is a minor duplication of `_parse_target_ip()` from the window ablation script. Not a blocker.

---

## Code Modification Status

Application code modified: **Yes**  
- `app/detection/detectors/tls_c2_detector.py` (added two fields to evidence stats)  
- `tests/test_tls_c2_detector.py` (updated mock to match current feature schema)

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
