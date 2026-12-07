-- Service Testing Module: Authorized endpoint registration and safe synthetic check history.

-- Allow non-incident human approvals (e.g., authorizing external service targets)
ALTER TABLE approval_requests
    ALTER COLUMN incident_id DROP NOT NULL;

CREATE TABLE IF NOT EXISTS monitored_services (
    service_id UUID PRIMARY KEY,
    name VARCHAR(128) NOT NULL,
    base_url VARCHAR(512) NOT NULL,
    health_path VARCHAR(256) NOT NULL DEFAULT '/',
    authorized_by VARCHAR(128) NOT NULL,
    authorization_note TEXT NOT NULL,
    ownership_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_status VARCHAR(32) NOT NULL,
    approval_id UUID NULL REFERENCES approval_requests(approval_id) ON DELETE SET NULL,
    check_health BOOLEAN NOT NULL DEFAULT TRUE,
    check_http_status BOOLEAN NOT NULL DEFAULT TRUE,
    check_response_time BOOLEAN NOT NULL DEFAULT TRUE,
    check_ssl BOOLEAN NOT NULL DEFAULT TRUE,
    expected_status_code INTEGER NOT NULL DEFAULT 200,
    max_response_time_ms INTEGER NOT NULL DEFAULT 2000,
    ssl_expiry_warning_days INTEGER NOT NULL DEFAULT 14,
    auto_diagnose_on_failure BOOLEAN NOT NULL DEFAULT TRUE,
    last_test_status VARCHAR(32) NULL,
    last_tested_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_monitored_services_status_created
    ON monitored_services (authorization_status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_monitored_services_approval_id
    ON monitored_services (approval_id);

CREATE TABLE IF NOT EXISTS service_test_runs (
    test_run_id UUID PRIMARY KEY,
    service_id UUID NOT NULL REFERENCES monitored_services(service_id) ON DELETE CASCADE,
    triggered_by VARCHAR(128) NOT NULL,
    overall_status VARCHAR(32) NOT NULL,
    http_status INTEGER NULL,
    response_time_ms DOUBLE PRECISION NULL,
    ssl_valid BOOLEAN NULL,
    ssl_days_remaining INTEGER NULL,
    ssl_expires_at TIMESTAMPTZ NULL,
    checks JSONB NOT NULL DEFAULT '[]'::jsonb,
    failure_reason TEXT NULL,
    incident_id UUID NULL REFERENCES incidents(id) ON DELETE SET NULL,
    diagnosis_id UUID NULL REFERENCES incident_diagnoses(diagnosis_id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NOT NULL,
    completed_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_service_test_runs_service_started
    ON service_test_runs (service_id, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_service_test_runs_started
    ON service_test_runs (started_at DESC);
