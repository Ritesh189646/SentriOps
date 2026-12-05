"""Pydantic schemas for Phase 7 controlled remediation and recovery verification."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.safety import RiskLevel

TargetService = Literal["sentriops-api", "sentriops-postgres"]

RemediationStatus = Literal[
    "proposed",
    "awaiting_approval",
    "approved",
    "rejected",
    "executing",
    "executed",
    "execution_failed",
    "pending_manual",
    "investigation_recommended",
    "recovered",
    "partially_recovered",
    "not_recovered",
    "verification_failed",
]

RemediationExecutionStatus = Literal[
    "not_started",
    "executing",
    "executed",
    "failed",
    "timed_out",
    "pending_manual",
    "rejected",
    "skipped",
]

RecoveryStatus = Literal[
    "recovered",
    "partially_recovered",
    "not_recovered",
    "verification_failed",
    "verification_pending",
]


class RestartApiServiceArgs(BaseModel):
    """Strict parameters for Action A: restart_api_service (fixed target, no container arg)."""

    model_config = ConfigDict(extra="forbid")
    reason: str = Field(..., min_length=3, max_length=400)


class RerunDiagnosticArgs(BaseModel):
    """Strict parameters for Action B: rerun_diagnostic (read-only allowlisted probe)."""

    model_config = ConfigDict(extra="forbid")
    check_name: Literal["database_ping", "migrations_status", "pytest_health_check"] = (
        "database_ping"
    )


class RecheckDatabaseArgs(BaseModel):
    """Strict parameters for Action C: recheck_database_connectivity (no parameters)."""

    model_config = ConfigDict(extra="forbid")


class RemediationActionDefinition(BaseModel):
    """Public metadata describing a server-registered remediation action."""

    action_id: str
    name: str
    description: str
    target_service: TargetService
    risk_level: RiskLevel
    required_parameters: dict[str, Any]
    preconditions: list[str]
    approval_required: bool
    execution_timeout_seconds: float
    verification_procedure: list[str]
    failure_handling: str


class RemediationActionListResponse(BaseModel):
    """Response payload listing all server-registered remediation actions."""

    actions: list[RemediationActionDefinition]
    count: int


class GeminiRemediationSelection(BaseModel):
    """Structured selection requested from Gemini strictly over registered actions."""

    action_id: str = Field(..., min_length=1, max_length=128)
    reason: str = Field(..., min_length=5, max_length=1000)
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    expected_outcome: str = Field(..., min_length=5, max_length=600)
    diagnostic_check_name: (
        Literal["database_ping", "migrations_status", "pytest_health_check"] | None
    ) = None
    recommend_further_investigation: bool = False


class RemediationProposal(BaseModel):
    """Validated Phase 7 remediation proposal bound to incident, diagnosis, and evidence."""

    incident_id: UUID
    diagnosis_id: UUID | None = None
    action_id: str
    action_name: str
    target_service: TargetService
    parameters: dict[str, Any] = Field(default_factory=dict)
    reason: str
    supporting_evidence_ids: list[UUID] = Field(default_factory=list)
    expected_outcome: str
    preconditions: list[str] = Field(default_factory=list)
    risk_level: RiskLevel
    approval_required: bool
    verification_plan: list[str] = Field(default_factory=list)
    status: RemediationStatus
    recommended_next_step: Literal[
        "execute_remediation",
        "await_human_approval",
        "further_investigation",
        "rejected",
    ] = "await_human_approval"
    model_provider: str | None = None
    model_name: str | None = None


class ProposeRemediationRequest(BaseModel):
    """Optional request overrides when requesting a remediation proposal."""

    model_config = ConfigDict(extra="forbid")
    action_id: str | None = Field(default=None, min_length=1, max_length=128)
    parameters: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = Field(default=None, min_length=3, max_length=1000)
    supporting_evidence_ids: list[UUID] | None = None
    use_llm: bool = True


class ExecuteRemediationRequest(BaseModel):
    """Optional execution metadata for POST /remediation/{remediation_id}/execute."""

    model_config = ConfigDict(extra="forbid")
    actor: str = Field(default="local-dev-operator", min_length=1, max_length=128)
    run_verification: bool = True


class HealthSnapshot(BaseModel):
    """Structured pre- or post-remediation health & signal snapshot."""

    captured_at: datetime
    application_status: str
    health_http_status: int
    database_connected: bool
    database_status: str
    error_logs_in_window: int = 0
    http_5xx_in_window: int = 0
    detail: str | None = None


class VerificationCheckItem(BaseModel):
    """Single independent check run during recovery verification."""

    check_name: str
    passed: bool
    detail: str
    observed: dict[str, Any] = Field(default_factory=dict)


class RecoveryVerificationResult(BaseModel):
    """Structured result of independent Phase 7 recovery verification."""

    remediation_id: UUID
    incident_id: UUID
    pre_remediation_health: HealthSnapshot | None = None
    action_execution_result: dict[str, Any] | None = None
    post_remediation_health: HealthSnapshot
    verification_timestamp: datetime
    verification_checks_performed: list[VerificationCheckItem]
    recovery_status: RecoveryStatus
    remaining_errors: list[str] = Field(default_factory=list)
    incident_resolved: bool = False
    post_action_evidence_id: UUID | None = None
    recovery_evidence_id: UUID | None = None


class RemediationRecord(BaseModel):
    """Complete persisted lifecycle record of a single remediation attempt."""

    remediation_id: UUID
    incident_id: UUID
    diagnosis_id: UUID | None = None
    action_id: str
    proposal: RemediationProposal
    approval_id: UUID | None = None
    status: RemediationStatus
    execution_status: RemediationExecutionStatus = "not_started"
    execution_result: dict[str, Any] | None = None
    pre_action_evidence: dict[str, Any] | None = None
    post_action_evidence: dict[str, Any] | None = None
    verification_result: RecoveryVerificationResult | None = None
    recovery_status: RecoveryStatus | None = None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None = None


class RemediationHistoryResponse(BaseModel):
    """Chronological remediation history for an incident (newest first)."""

    incident_id: UUID
    items: list[RemediationRecord]
    count: int
