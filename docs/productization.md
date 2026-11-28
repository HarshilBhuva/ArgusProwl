# Productization and release readiness

**Current posture:** Beta  
**Supported product profile:** single instance, single tenant per deployment, SQLite-backed persistence  
**Last reviewed:** 2026-11-29

This document is the current release-facing assessment for the consolidated ArgusProwl repository. It replaces historical notes carried over from the former Threat_Hunter repository. CI status is evidence for specific automated checks, not a production certification.

## Product definition

ArgusProwl is an open-source-first threat-hunting and analyst-assistance suite. It brings supported telemetry, rule-based hunting signals, evidence provenance, entity pivots, and incident workflows into one local analyst experience.

It is intentionally not:
- a replacement for specialist EDR, NDR, IDS, SIEM, or SOAR platforms;
- a universal host sensor or packet-capture agent;
- a distributed multi-tenant service;
- an autonomous response platform;
- a public wrapper around proprietary ML weights.

The core platform must remain useful without a model. CHIMERA's proprietary C2 model, training assets, and detector pipeline remain separate. PacketHawk remains a separate packet-processing project.

## What is implemented

| Product area | Current implementation | Important boundary |
| --- | --- | --- |
| Analyst interface | React/TypeScript UI for dashboard, alerts, incidents, hunts, entities, rules, IOCs, evidence, and ATT&CK context | API and source configuration determine available data |
| Telemetry | Configurable collectors and parsers for supported Zeek, Suricata, Sysmon, Windows Event Log, and Linux Audit paths; historical replay | Not every collector is enabled by default; OS permissions and source availability matter |
| Detection | YAML-configured rules, feature extraction, event detectors, bounded temporal analytics, and correlation | A match is a hunting signal, not proof of compromise |
| Context | Entity extraction, prevalence, optional threat-intelligence provider lookups, and evidence fusion | Provider coverage and freshness depend on configuration |
| Alert lifecycle | Decision engine, deduplication, persistence options, and analyst workflows | Alert queue is bounded and process-local |
| Evidence | Durable telemetry records, source/detection/contributor provenance, indexed evidence search | Retention and storage capacity require operator policy |
| Entity intelligence | Indexed relational SQLite projections and evidence-backed pivots | Not a separate graph database |
| Access control | API-key/browser-session authentication, viewer/analyst/admin roles, revocation, deny-by-default authorization, and audit records | Local development defaults are not safe for untrusted network exposure |
| Recovery | Alert/evidence outbox, idempotent reconciliation, SQLite backup sets, and restic-based off-host backup tooling | At-least-once recovery; remote repository and host-loss restore must be validated per deployment |

## Verification evidence

The repository CI workflows cover the following paths:

- **Backend CI:** Python compile checks, Ruff, the full pytest suite, configuration validation, Bandit, PostgreSQL adapter integration, Docker-backed API startup/health, and a real Zeek PCAP replay through the production event path.
- **Docker Build:** image build and container lifecycle/persistent-volume checks.
- **Frontend CI:** TypeScript checking, Vitest, production build, and Playwright browser tests when frontend files change.
- **CTU-IDSEVAL-6:** separate labeled-PCAP evaluation workflow that replays six captures through Zeek and ArgusProwl and reports per-capture label coverage and confusion-matrix metrics.

The Backend CI and Docker Build workflows both passed for the contextual-intelligence batching change merged as PR #110. That confirms the current test, security-scan, integration, real-Zeek replay, and image-build paths for that commit. It is not a performance claim: the same-runner unprofiled before/after benchmark must be completed before publishing a speedup.

The real Zeek quickstart acceptance test is a narrow benign integration baseline. It proves a pinned PCAP can be processed by Zeek, parsed, submitted to the production event path, and persisted with expected provenance. It does not establish malicious detection efficacy.

## Detection evaluation: publish the limitations

The CTU-IDSEVAL-6 report is intentionally not summarized as one headline accuracy number. The captures are imbalanced by scenario, one malware capture has only 15.22% generated-flow label coverage, the benign capture exposes a high false-positive rate, and the periodicity rule is not a general C2 detector. Port-scan-only captures have no benign negatives and therefore cannot provide an FPR.

Do not use the aggregate micro F1 as a product claim. Do not claim broad malware/C2 detection efficacy. Do not tune detection thresholds against the evaluation set. See [Detection efficacy evaluation](detection-evaluation.md) for dataset provenance, matching rules, per-capture results, and interpretation.

## Supported deployment contract

The current supported profile is one instance per environment, with SQLite as the supported application store and a separately configured telemetry source. Docker Compose packages the API and web UI; it does not package host sensors, a packet-capture service, a message broker, or a telemetry lake.

For remote access, operators must provide TLS termination, network restrictions, protected secrets, and least-privilege credentials. For backup, operators must configure their own encrypted restic/S3-compatible repository, protect the recovery password independently, enable scheduling, alert on stale/failed backups, and complete an isolated host-loss restore drill.

PostgreSQL adapter contract tests are not equivalent to full application-store parity. Multi-replica and shared multi-tenant deployments are outside the supported scope.

## Remaining gates before Stable

These are real release gates, not a roadmap of speculative features:

1. **Operational restore proof:** complete a host-loss restore drill using a deployment's actual S3-compatible repository and independently protected recovery key; record measured restore time before publishing RPO/RTO.
2. **Retention lifecycle:** define and test consistent retention for alerts, incidents, hunts, evidence, and audit records, including dangling/tombstoned evidence references and concurrent search.
3. **Detection acceptance:** add independent benign enterprise traffic and labeled malicious holdouts; report per-scenario precision, recall, FPR, label coverage, and capture accounting. Keep training/tuning data separate from holdout data.
4. **Rule lifecycle:** complete versioning, enable/disable, rollback, audit history, and positive/negative regression fixtures for every high-value shipped rule.
5. **Release engineering:** publish versioned images, SBOM, provenance/signatures, release notes, and tested upgrade/rollback instructions from a clean tagged install.
6. **Operational observability:** make queue loss, persistence degradation, pending recovery age/count, disk/WAL growth, backup freshness, and audit-checkpoint health actionable for operators.

## Explicitly out of scope for the current release

- Rust rewrite or language migration without measured end-to-end benefit.
- Kubernetes, multi-node execution, or horizontal worker scaling.
- Shared multi-tenant SaaS.
- PostgreSQL/ClickHouse parity without a concrete deployment requirement.
- Autonomous containment or remediation.
- Bundled universal host sensor, packet-capture agent, message broker, or telemetry lake.
- Additional proprietary ML detectors or model weights in the public distribution.

## Release statement

ArgusProwl is a substantive Beta project with a working analyst interface, a modular normalized-event pipeline, bounded rule/temporal hunting, evidence and entity investigation, access controls, recovery tooling, and automated real-telemetry integration coverage.

It is not yet a Stable or production-certified security platform. The next maturity step is operational proof and representative detection validation—not adding more infrastructure or rewriting the core in another language.
