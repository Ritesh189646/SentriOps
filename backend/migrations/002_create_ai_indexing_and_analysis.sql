-- Phase 3: Indexed evidence embeddings and persisted AI analysis audit records.

CREATE TABLE IF NOT EXISTS indexed_evidence (
    index_id VARCHAR(64) PRIMARY KEY,
    evidence_id UUID NOT NULL UNIQUE REFERENCES evidence(id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    evidence_type VARCHAR(64) NOT NULL,
    evidence_source VARCHAR(128) NOT NULL,
    evidence_collected_at TIMESTAMPTZ NOT NULL,
    content_hash VARCHAR(64) NOT NULL,
    prepared_text TEXT NOT NULL,
    embedding_model VARCHAR(128) NOT NULL,
    embedding JSONB NULL,
    status VARCHAR(32) NOT NULL,
    error_message TEXT NULL,
    indexed_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_indexed_evidence_incident_id
    ON indexed_evidence (incident_id);

CREATE INDEX IF NOT EXISTS idx_indexed_evidence_status
    ON indexed_evidence (status);

CREATE TABLE IF NOT EXISTS incident_analyses (
    id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    provider VARCHAR(64) NOT NULL,
    model VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL,
    error_category VARCHAR(64) NULL,
    error_message TEXT NULL,
    referenced_evidence_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    analysis_output JSONB NULL,
    analyzed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_analyses_incident_id_analyzed_at
    ON incident_analyses (incident_id, analyzed_at DESC);

CREATE INDEX IF NOT EXISTS idx_incident_analyses_status
    ON incident_analyses (status);
