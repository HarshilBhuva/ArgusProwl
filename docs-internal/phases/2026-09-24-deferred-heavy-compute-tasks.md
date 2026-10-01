---
title: "Deferred Heavy Compute Tasks"
type: phase_report
date: 2026-09-24
status: active
components:
  - clickhouse
  - zeek
  - scripts/simulate_c2_beacon.py
  - scripts/evaluate_jitter_boundary.py
related_docs: []
---

# Deferred Heavy Compute Tasks (Hardware Constraints)

Due to resource limits on the current local development machine, the following tasks require too much concurrent CPU/RAM and are deferred. They should be run independently when background services can be safely stopped, or offloaded to a cloud instance/dedicated lab machine.

## 1. Full Jitter Boundary Matrix Sweep (N=40)
- **What it is:** Running the 18-combination sweep of interval/jitter permutations to generate the Attacker Tax curve.
- **Why it's heavy:** Requires Python `asyncio` to run 720+ precise sleep loops while Zeek, Vector, and ClickHouse constantly process network I/O and disk writes in the background.
- **Current Status:** Script logic is verified working (N=10 runs). The final data collection is pending.

## 2. Live Sliver C2 Verification (Validity Tier)
- **What it is:** Generating Go-compiled mTLS beacons using the Sliver C2 server and executing them on a victim container to verify model generalization.
- **Why it's heavy:** Compiling Go binaries inside a Docker container heavily spikes the CPU. Running 5 containers concurrently (Zeek, Vector, ClickHouse, Sliver-Server, Ubuntu-Victim) causes kernel resource starvation and container crashes.
- **Current Status:** Approach defined. Awaiting dedicated compute window to run the 4-minute telemetry capture.

## 3. Random Forest Hyperparameter Grid Search
- **What it is:** Re-training the Scikit-Learn `RandomForestClassifier` on the accumulated dataset to find the optimal depth and tree count.
- **Why it's heavy:** CPU-bound ML training process that locks up all cores.
- **Current Status:** Current model weights are locked.

## 4. Organic Benign Traffic Capture (FPR Tier)
- **What it is:** Capturing 1 hour of normal web browsing via `tcpdump` and replaying the massive PCAP file through Zeek for False Positive evaluation.
- **Why it's heavy:** Zeek requires significant RAM to process heavy, unstructured, real-world web traffic pcaps.

## 5. Noise Floor Calibration (Baseline Replication)
- **What it is:** Running the `interval=5, jitter=0.0` test condition at N=40, repeated 5 separate times.
- **Why it's necessary:** To prove the natural network/OS variance is a stable noise floor (e.g., consistently CV = 0.12–0.15) and not a low-sample statistical fluke.
- **Current Status:** Pending. Must be executed and verified before the full 18-cell matrix is run.

## Related Documents

- [[2026-09-24-build-context-graph-script]]
- [[2026-09-22-benign-traffic-simulator]]
- [[2026-09-13-phase75-entities-api-fix]]
- [[2026-09-11-phase-7-4-investigation-timeline]]
- [[2026-09-23-evaluate-jitter-boundary-patch]]
- [[2026-09-12-api-local-first-default-hardening]]
- [[2026-09-13-one-command-local-startup]]
- [[2026-09-13-phase75-rules-api-contract]]
