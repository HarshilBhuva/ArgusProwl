# DETECTION DESIGN & CONTRACTS — Threat Hunter

## Detection Strategy Statement

> Threat Hunter does **NOT** need to implement every MITRE ATT&CK technique internally.
> The primary objective is to combine telemetry, existing security tooling, behavioral analytics, context, and explainable evidence into high-confidence, analyst-useful conclusions.

---

## 1. Core Detection Contracts

### `DetectionResult` (Canonical Runtime Contract)
Detectors produce standard `DetectionResult` instances (`app/models/detection_result.py`):
- `rule_id`: Unique identifier for the rule (e.g., `beaconing_c2`).
- `event_id` / `event_ids`: Single or list of raw event IDs contributing to detection.
- `matched`: Boolean indicating if confidence and rule criteria met detection threshold.
- `severity`: Standard `Severity` enum (`INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- `confidence`: Calculated float in range `[0.0, 1.0]`.
- `evidence`: Structured list of key-value evidence dictionaries.
- `explanation`: Analyst-friendly narrative summary explaining why the alert fired.

### Structured Evidence Format
Evidence must be represented as a list of typed observation objects:
```json
[
  {"field": "destination", "observed": "203.0.113.50", "condition": "equals"},
  {"field": "destination_port", "observed": 8443, "condition": "equals"},
  {"field": "observation_count", "observed": 16, "condition": "greater_than_or_equal"},
  {"field": "periodicity_score", "observed": 0.92, "condition": "greater_than_or_equal"},
  {"field": "process_name", "observed": "svchost.exe", "condition": "equals"},
  {"field": "direction", "observed": "outbound", "condition": "equals"}
]
```

### Explanation Format
Explanations must synthesize process, network, and timing evidence into concise analyst prose:
> The Process `svchost.exe` (PID 1234), user `NT AUTHORITY\SYSTEM` on `workstation01` repeatedly communicated with `203.0.113.50:8443` over the observation window with `very_high` timing periodicity (score: 0.920).

---

## 2. Confidence & Scoring Principles

### Preventing Score Saturation
Confidence calculations must combine periodicity with context while avoiding saturation:
- **Base Periodicity**: Up to $0.55 \times \text{periodicity\_score}$.
- **Observation Count**: Up to $0.15$ ($\min(\text{count} / 30, 1.0) \times 0.15$).
- **Process Context**: $+0.15$ if `process_name` is present and correlated.
- **Network Context**: $+0.10$ if traffic `direction == "outbound"`.
- **Benign Service Discounts**: Subtractions applied for known high-volume periodic protocols:
  - NTP (Port 123): $-0.45$
  - HTTP / HTTPS (Ports 80, 443): $-0.41$
- **Clamping**: Final confidence score is clamped strictly to `[0.0, 1.0]`.

### False-Positive Suppression
- Periodicity alone does not equal C2 beaconing.
- Require minimum observation counts ($\ge 10$) and observation duration ($\ge 300\text{s}$).
- Require net confidence after discounts to equal or exceed threshold ($\ge 0.50$).

---

## 3. Temporal State & Idempotency Rules

- **Host Isolation**: State tracking keys must combine source and destination context `(src_ip, dst_ip, dst_port)` to prevent cross-host contamination.
- **Idempotency**: Repeated delivery of identical events (matched by `source_record_id` or `event_id`) must be ignored by state tracking and must not inflate observation counts.
- **State Bounding**: In-memory state tracking must enforce maximum key count (`max_keys`), maximum per-bucket observations (`max_obs`), and time-based window purges (`window_duration`).

---

## 4. Evidence vs Alert Separation

- **Detectors produce Evidence**: Detectors evaluate rules and emit `DetectionResult` objects. They do **not** format or send alerts.
- **DecisionEngine synthesizes Alerts**: The `DecisionEngine` evaluates `DetectionResult` objects, performs correlation across detectors, applies deduplication logic, and creates `Alert` objects.
- **Analyst Utility First**: High confidence with detailed evidence is preferred over flooding analysts with low-confidence noise.
