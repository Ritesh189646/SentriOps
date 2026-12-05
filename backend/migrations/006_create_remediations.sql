-- Phase 7: Controlled remediation history, execution state, and recovery verification.

CREATE TABLE IF NOT EXISTS remediations (
    remediation_id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    diagnosis_id UUID NULL REFERENCES incident_diagnoses(diagnosis_id) ON DELETE SET NULL,
    action_id VARCHAR(128) NOT NULL,
    proposal JSONB NOT NULL,
    approval_id UUID NULL REFERENCES approval_requests(approval_id) ON DELETE SET NULL,
    status VARCHAR(48) NOT NULL,
    execution_status VARCHAR(48) NULL,
    execution_result JSONB NULL,
    pre_action_evidence JSONB NULL,
    post_action_evidence JSONB NULL,
    verification_result JSONB NULL,
    recovery_status VARCHAR(32) NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_remediations_incident_created
    ON remediations (incident_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_remediations_status_created
    ON remediations (status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_remediations_approval_id
    ON remediations (approval_id);
