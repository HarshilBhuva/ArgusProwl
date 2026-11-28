# ArgusProwl architecture

ArgusProwl is a single-instance, analyst-led threat-hunting application. Its architecture is intentionally smaller than a SIEM/SOAR platform: it accepts telemetry from configured sources, normalizes it, runs bounded hunting logic, preserves evidence, and exposes investigation workflows through an API and web interface.

The diagrams below describe the shipped product boundary. They are not a promise of distributed execution or full SIEM feature parity.

<p align="center">
  <img src="assets/architecture-overview.svg" alt="ArgusProwl architecture: telemetry sources, normalized event pipeline, evidence and analyst workflows" width="100%" />
</p>

## Runtime components

| Component | Responsibility | Current implementation |
| --- | --- | --- |
| Collectors | Read configured host/network sources and enqueue records | Collector registry and manager; source availability depends on OS permissions and configuration |
| Parsers | Convert source records into canonical events | Zeek, Suricata, Sysmon, Windows Event Log, and Linux Audit parser/collector paths |
| Normalized event | Stable boundary between source adapters and analysis | Validated `NormalizedEvent` model with source identity, event identity, timestamps, canonical fields, attributes, and metadata |
| Ingestion buffer | Decouple producers from the consumer | Bounded FIFO buffer with configured overflow policy and loss/reject counters |
| Processing loop | Run one ordered application pipeline for each accepted event | Application-owned worker thread |
| Hunting and detection | Evaluate rules and behavioral/temporal signals | YAML-backed rules, feature extraction, event detectors, bounded temporal state, and correlation |
| Contextual intelligence | Add prevalence and threat-intelligence context | Per-event context extraction, provider lookups, and evidence fusion |
| Decision and alerting | Convert detections into analyst-facing alerts | Decision engine, deduplication, bounded alert workflow queue, optional durable alert persistence |
| Evidence and entity intelligence | Preserve source records, provenance, and investigation pivots | SQLite evidence store and indexed relational entity projections |
| Analyst interface | Search and investigate findings | FastAPI API plus React/TypeScript interface served by the application |

## Event lifecycle

<p align="center">
  <img src="assets/detection-lifecycle.svg" alt="ArgusProwl detection and alert lifecycle" width="100%" />
</p>

1. A configured collector or replay command reads a source record.
2. A parser maps it to a canonical `NormalizedEvent`. Unknown or source-specific information can remain in namespaced attributes rather than being discarded.
3. The event enters the bounded ingestion buffer. The selected overflow policy is explicit and observable; acceptance is not an unlimited durability guarantee.
4. The application worker updates temporal, endpoint-correlation, prevalence, and behavior context, then extracts features.
5. Rule-based, feature-based, temporal, and correlation detectors return `DetectionResult` objects.
6. Contextual intelligence enriches each result. Identical entity-context lookups may be reused within one event, while evidence fusion remains specific to each detection.
7. The decision engine applies alert policy and deduplication. Alert creation is distinct from raw telemetry evidence persistence.
8. The evidence service records observed events and detection/contributor provenance. The analyst interface exposes alerts, evidence, entities, incidents, hunts, IOCs, rules, and ATT&CK context where configured.

## Persistence and recovery boundaries

SQLite is the supported default application store for the current single-node product profile. Alert persistence and telemetry evidence use separate persistence components and may commit independently.

The alert/evidence recovery outbox captures the available source and contributor payloads with the alert transaction. Startup recovery and the reconciliation command replay pending work idempotently. This is **at-least-once recovery**, not a cross-database transaction or exactly-once guarantee. Telemetry that was unavailable when the recovery envelope was created cannot be reconstructed later.

Entity intelligence is a derived, indexed SQLite projection over evidence. It is deliberately not a separately operated graph database. Entity and relationship pivots retain event provenance; references to expired payloads can remain as unavailable/tombstoned references.

The ingestion buffer and alert workflow queue are bounded, process-local structures. Durable alert/evidence stores are not the same thing as those queues. Operators must monitor queue pressure, dropped/rejected events, persistence errors, disk growth, and pending recovery work.

See [Persistence guarantees](persistence-guarantees.md), [Security](security.md), and [Backup operations](backup-operations.md) for the operational contract.

## Deployment topology

The supported v1/Beta deployment profile is:

- one ArgusProwl application instance per environment;
- one local SQLite-backed application data set;
- the bundled API and React UI;
- telemetry supplied by separately configured collectors or historical replay;
- external TLS termination and network restrictions when remote access is required.

The default Compose deployment does not bundle a host sensor, packet-capture service, telemetry lake, message broker, or external threat-intelligence platform. Integrations should use supported formats and provider/API boundaries rather than forcing those services into the default installation.

The PostgreSQL adapter has integration coverage at its adapter contract, but it is not full application-store parity. Shared multi-tenant deployments, multi-replica processing, and horizontal scaling are not supported claims.

## Product boundaries

- ArgusProwl is a threat-hunting and investigation assistant, not a replacement for specialist EDR, NDR, IDS, SIEM, or SOAR products.
- Native detection is explainable and evidence-led. A match is an investigative signal, not proof of malicious activity.
- No autonomous containment or remediation is performed.
- CHIMERA's proprietary ML model, training data, and detector pipeline remain a separate product and are not included in this repository.
- PacketHawk remains a separate packet-processing project; integrations should use stable outputs and measured need rather than absorbing its implementation.
- Open-source integrations require independent code, rule, signature, data, and model-license review.

## Related documentation

- [Product principles](product-principles.md)
- [Open-source ecosystem](open-source-ecosystem.md)
- [Detection evaluation](detection-evaluation.md)
- [Real telemetry validation](real-telemetry-validation.md)
- [Alpha exit and Beta readiness](alpha-exit-readiness.md)
