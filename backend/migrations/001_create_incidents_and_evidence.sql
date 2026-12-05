-- Phase 2: Create incidents and evidence tables with foreign keys and indexes.

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    fingerprint VARCHAR(255) NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL,
    severity VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL,
    source VARCHAR(128) NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    resolved_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_incidents_fingerprint_status
    ON incidents (fingerprint, status);

CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents (status);

CREATE INDEX IF NOT EXISTS idx_incidents_last_seen_at
    ON incidents (last_seen_at DESC);

-- Prevent duplicate active ('open') incidents for the same fingerprint even under concurrency.
CREATE UNIQUE INDEX IF NOT EXISTS uq_incidents_open_fingerprint
    ON incidents (fingerprint)
    WHERE status = 'open';

CREATE TABLE IF NOT EXISTS evidence (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    evidence_type VARCHAR(64) NOT NULL,
    source VARCHAR(128) NOT NULL,
    content JSONB NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_incident_id
    ON evidence (incident_id);

CREATE INDEX IF NOT EXISTS idx_evidence_collected_at
    ON evidence (collected_at DESC);
