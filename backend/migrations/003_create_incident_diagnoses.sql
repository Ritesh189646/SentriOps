-- Phase 4: Evidence-grounded incident diagnoses with full preserved history.

CREATE TABLE IF NOT EXISTS incident_diagnoses (
    diagnosis_id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    summary TEXT NOT NULL,
    structured_diagnosis JSONB NULL,
    evidence_references JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_provider VARCHAR(64) NOT NULL,
    model_name VARCHAR(128) NOT NULL,
    validation_status VARCHAR(32) NOT NULL,
    error_category VARCHAR(64) NULL,
    error_message TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incident_diagnoses_incident_created
    ON incident_diagnoses (incident_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_incident_diagnoses_validation_status
    ON incident_diagnoses (validation_status);
