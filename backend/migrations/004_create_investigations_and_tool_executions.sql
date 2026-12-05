-- Phase 5: Controlled MCP investigations and tool execution audit history.

CREATE TABLE IF NOT EXISTS investigations (
    investigation_id UUID PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    diagnosis_id UUID NULL REFERENCES incident_diagnoses(diagnosis_id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL,
    summary TEXT NOT NULL,
    structured_summary JSONB NULL,
    tool_calls_count INTEGER NOT NULL DEFAULT 0,
    model_provider VARCHAR(64) NOT NULL,
    model_name VARCHAR(128) NOT NULL,
    error_category VARCHAR(64) NULL,
    error_message TEXT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_investigations_incident_completed
    ON investigations (incident_id, completed_at DESC);

CREATE TABLE IF NOT EXISTS tool_executions (
    execution_id UUID PRIMARY KEY,
    investigation_id UUID NOT NULL REFERENCES investigations(investigation_id) ON DELETE CASCADE,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    tool_name VARCHAR(128) NOT NULL,
    validated_arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
    execution_status VARCHAR(32) NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL,
    result_summary JSONB NULL,
    error_category VARCHAR(64) NULL,
    error_message TEXT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_tool_executions_incident_started
    ON tool_executions (incident_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_tool_executions_investigation_started
    ON tool_executions (investigation_id, started_at ASC);
