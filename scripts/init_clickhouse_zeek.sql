-- ============================================================================
-- ArgusProwl ClickHouse Initialization Script
-- Zeek SSL Raw and Normalized Event Tables
-- ============================================================================
--
-- This script creates the `argusprowl` database and two tables:
--   1. `raw_zeek_ssl`     — raw Zeek SSL log records ingested via Vector
--   2. `normalized_events` — canonical NormalizedEvent envelopes for detection
--
-- Usage:
--   clickhouse-client --multiquery -f scripts/init_clickhouse_zeek.sql
--
-- Prerequisites:
--   - ClickHouse server running and accessible
--   - User has CREATE DATABASE and CREATE TABLE privileges
-- ============================================================================

-- ---------------------------------------------------------------------------
-- Create database if it does not already exist
-- ---------------------------------------------------------------------------
CREATE DATABASE IF NOT EXISTS argusprowl;

USE argusprowl;

-- ---------------------------------------------------------------------------
-- Table: raw_zeek_ssl
--
-- Stores raw Zeek SSL log records as ingested by Vector.
-- Partitioned by month for efficient time-range queries.
-- Ordered by (ts, id_orig_h, id_resp_h, uid) for fast lookups by connection.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS raw_zeek_ssl
(
    -- Provenance metadata injected by Vector transform
    _ingest_timestamp DateTime64(6, 'UTC') COMMENT 'When Vector ingested the record',
    _sensor_id        String         COMMENT 'Sensor identifier from SENSOR_NAME env var',
    _log_source       String         COMMENT 'Log source type, always "zeek.ssl"',

    -- Zeek SSL fields
    ts                DateTime64(6, 'UTC') COMMENT 'Original Zeek connection timestamp',
    uid               String         COMMENT 'Zeek unique connection identifier',
    id_orig_h         String         COMMENT 'Originating IP address',
    id_orig_p         UInt16         COMMENT 'Originating port',
    id_resp_h         String         COMMENT 'Responding IP address',
    id_resp_p         UInt16         COMMENT 'Responding port',
    version           String         COMMENT 'TLS version (e.g., "1.2", "1.3")',
    cipher            String         COMMENT 'Negotiated cipher suite',
    curve             String         COMMENT 'Elliptic curve used (if applicable)',
    server_name       String         COMMENT 'TLS SNI / server name',
    established       Nullable(UInt8) COMMENT 'Whether TLS handshake was established',
    resumed           Nullable(UInt8) COMMENT 'Whether session was resumed',
    cert_chain_fuids  Array(String)  COMMENT 'File UIDs of certificates in chain',
    subject           String         COMMENT 'Certificate subject DN',
    issuer            String         COMMENT 'Certificate issuer DN',
    duration          Float64        COMMENT 'Connection duration in seconds',
    orig_bytes        UInt64         COMMENT 'Bytes sent by originator',
    resp_bytes        UInt64         COMMENT 'Bytes sent by responder'
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(ts)
ORDER BY (ts, id_orig_h, id_resp_h, uid)
SETTINGS index_granularity = 8192;

-- ---------------------------------------------------------------------------
-- Table: normalized_events
--
-- Stores canonical NormalizedEvent envelopes for detection pipeline consumption.
-- Partitioned by month for efficient time-range queries.
-- Ordered by (timestamp, destination_ip, source_ip, event_type) for fast
-- analyst queries and detection lookups.
--
-- This table is populated by the Threat Hunter ingestion pipeline after
-- normalization, not directly by Vector.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS normalized_events
(
    -- Core event identity
    event_id          UUID           COMMENT 'Canonical event UUID',
    event_type        String         COMMENT 'Event type (e.g., NETWORK_FLOW)',
    source_type       String         COMMENT 'Source type (e.g., zeek)',
    severity          String         COMMENT 'Severity level (e.g., info, warning, critical)',

    -- Timestamp and provenance
    timestamp         DateTime64(6, 'UTC') COMMENT 'Normalized event timestamp',
    sensor_id         String         COMMENT 'Sensor that generated the event',
    source_ip         String         COMMENT 'Source/originating IP address',
    source_port       UInt16         COMMENT 'Source/originating port',
    destination_ip    String         COMMENT 'Destination IP address',
    destination_port  UInt16         COMMENT 'Destination port',
    protocol          String         COMMENT 'Network protocol (e.g., TCP)',
    service           String         COMMENT 'Service name (e.g., TLS)',

    -- Zeek-specific fields
    zeek_uid          String         COMMENT 'Original Zeek connection UID',
    raw_source        String         COMMENT 'Raw log source path',
    raw_payload       String         COMMENT 'Original JSON payload (compressed)',

    -- TLS evidence fields
    tls_version       String         COMMENT 'TLS version from normalized event',
    tls_cipher        String         COMMENT 'TLS cipher suite',
    tls_sni           String         COMMENT 'TLS server name indicator',

    -- Flow statistics
    flow_duration     Float64        COMMENT 'Connection duration in seconds',
    orig_bytes        UInt64         COMMENT 'Originating bytes',
    resp_bytes        UInt64         COMMENT 'Responding bytes'
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (timestamp, destination_ip, source_ip, event_type)
SETTINGS index_granularity = 8192;

-- ---------------------------------------------------------------------------
-- Optional: Create a materialized view for automatic normalization
--
-- Uncomment the block below if you want ClickHouse to automatically populate
-- normalized_events from raw_zeek_ssl records. This requires the ingestion
-- pipeline to also write to raw_zeek_ssl with the same schema.
-- ---------------------------------------------------------------------------
-- CREATE MATERIALIZED VIEW IF NOT EXISTS normalized_events_mv
-- TO normalized_events AS
-- SELECT
--     generateUUIDv4() AS event_id,
--     'NETWORK_FLOW'   AS event_type,
--     'zeek'           AS source_type,
--     'info'           AS severity,
--     ts               AS timestamp,
--     _sensor_id       AS sensor_id,
--     id_orig_h        AS source_ip,
--     id_orig_p        AS source_port,
--     id_resp_h        AS destination_ip,
--     id_resp_p        AS destination_port,
--     'TCP'            AS protocol,
--     'TLS'            AS service,
--     uid              AS zeek_uid,
--     _log_source      AS raw_source,
--     ''               AS raw_payload,
--     version          AS tls_version,
--     cipher           AS tls_cipher,
--     server_name      AS tls_sni,
--     duration         AS flow_duration,
--     orig_bytes       AS orig_bytes,
--     resp_bytes       AS resp_bytes
-- FROM raw_zeek_ssl;

-- ---------------------------------------------------------------------------
-- Verification query
-- ---------------------------------------------------------------------------
SELECT
    'raw_zeek_ssl'      AS table_name,
    count()             AS row_count,
    min(ts)             AS earliest_record,
    max(ts)             AS latest_record
FROM raw_zeek_ssl
UNION ALL
SELECT
    'normalized_events' AS table_name,
    count()             AS row_count,
    min(timestamp)      AS earliest_record,
    max(timestamp)      AS latest_record
FROM normalized_events;
