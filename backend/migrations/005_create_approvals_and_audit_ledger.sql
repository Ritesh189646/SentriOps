-- Phase 6: Human approval requests and hash-linked audit ledger.

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    investigation_id UUID NULL REFERENCES investigations(investigation_id) ON DELETE SET NULL,
    requested_tool VARCHAR(128) NOT NULL,
    validated_arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
    arguments_hash VARCHAR(64) NOT NULL,
    action_description TEXT NOT NULL,
    risk_level VARCHAR(32) NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    approval_status VARCHAR(32) NOT NULL,
    approver_id VARCHAR(128) NULL,
    decision_at TIMESTAMPTZ NULL,
    rejection_reason TEXT NULL,
    execution_result JSONB NULL,
    executed_at TIMESTAMPTZ NULL
);

CREATE INDEX IF NOT EXISTS idx_approval_requests_status_requested
    ON approval_requests (approval_status, requested_at DESC);

CREATE INDEX IF NOT EXISTS idx_approval_requests_incident_requested
    ON approval_requests (incident_id, requested_at DESC);

CREATE TABLE IF NOT EXISTS audit_ledger (
    sequence_id BIGSERIAL UNIQUE NOT NULL,
    event_id UUID PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    incident_id UUID NULL,
    investigation_id UUID NULL,
    actor VARCHAR(128) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    action_summary TEXT NOT NULL,
    decision VARCHAR(64) NOT NULL,
    relevant_references JSONB NOT NULL DEFAULT '{}'::jsonb,
    previous_hash VARCHAR(64) NOT NULL,
    current_hash VARCHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ledger_sequence
    ON audit_ledger (sequence_id ASC);

CREATE INDEX IF NOT EXISTS idx_audit_ledger_incident_sequence
    ON audit_ledger (incident_id, sequence_id ASC);

CREATE INDEX IF NOT EXISTS idx_audit_ledger_event_type
    ON audit_ledger (event_type, sequence_id DESC);
