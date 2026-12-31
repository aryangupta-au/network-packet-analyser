-- DESIGN ONLY: illustrative PostgreSQL schema for storing analyser results.
-- The C++ tool itself writes text/JSON reports and does not connect to a
-- database. This schema shows how the JSON output could be persisted for
-- later querying (for example, feeding a small SOC-style dashboard).

CREATE TABLE captures (
    id            BIGSERIAL PRIMARY KEY,
    source_name   TEXT        NOT NULL,
    captured_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    packet_count  INTEGER     NOT NULL CHECK (packet_count >= 0),
    total_bytes   BIGINT      NOT NULL CHECK (total_bytes >= 0),
    duration_s    DOUBLE PRECISION NOT NULL CHECK (duration_s >= 0)
);

CREATE TABLE packets (
    id           BIGSERIAL PRIMARY KEY,
    capture_id   BIGINT NOT NULL REFERENCES captures (id) ON DELETE CASCADE,
    packet_index INTEGER NOT NULL,
    ts_seconds   DOUBLE PRECISION NOT NULL,
    protocol     TEXT NOT NULL,
    src_ip       INET,
    dst_ip       INET,
    src_port     INTEGER CHECK (src_port BETWEEN 0 AND 65535),
    dst_port     INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
    byte_count   INTEGER NOT NULL CHECK (byte_count >= 0),
    dns_qname    TEXT,
    http_method  TEXT,
    http_path    TEXT,
    tls_sni      TEXT,
    UNIQUE (capture_id, packet_index)
);

CREATE TABLE flows (
    id            BIGSERIAL PRIMARY KEY,
    capture_id    BIGINT NOT NULL REFERENCES captures (id) ON DELETE CASCADE,
    protocol      TEXT NOT NULL,
    endpoint_a    TEXT NOT NULL,
    endpoint_b    TEXT NOT NULL,
    packet_count  INTEGER NOT NULL,
    byte_count    BIGINT NOT NULL,
    duration_s    DOUBLE PRECISION NOT NULL,
    tcp_state     TEXT
);

CREATE TABLE findings (
    id           BIGSERIAL PRIMARY KEY,
    capture_id   BIGINT NOT NULL REFERENCES captures (id) ON DELETE CASCADE,
    rule_id      TEXT NOT NULL,
    severity     TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
    title        TEXT NOT NULL,
    detail       TEXT NOT NULL,
    source_host  INET,
    packet_indexes INTEGER[] NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_packets_capture_protocol ON packets (capture_id, protocol);
CREATE INDEX idx_findings_severity ON findings (severity, rule_id);

-- Example analyst queries:
--   SELECT rule_id, severity, count(*) FROM findings GROUP BY 1, 2 ORDER BY 2;
--   SELECT tls_sni, count(*) FROM packets WHERE tls_sni IS NOT NULL GROUP BY 1;
--   SELECT src_ip, sum(byte_count) AS bytes FROM packets GROUP BY 1 ORDER BY 2 DESC LIMIT 10;
