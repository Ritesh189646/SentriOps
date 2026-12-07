"""Pydantic schemas for Phase 6 safety policy, human approvals, and audit ledger."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, Field

RiskLevel = Literal["READ_ONLY", "LOW_RISK", "MUTATING", "HIGH_RISK", "BLOCKED"]
PolicyDecision = Literal["allow", "approval_required", "rejected", "blocked"]
ApprovalStatus = Literal[
    "pending",
    "approved",
    "rejected",
    "expired",
    "cancelled",
    "executed",
    "execution_failed",
]


class PolicyEvaluationResult(BaseModel):
    """Decision returned by SafetyPolicyService before any tool executes."""

    tool_name: str
    risk_level: RiskLevel
    decision: PolicyDecision
    reason: str
    requires_approval: bool
    permanently_blocked: bool = False


class ApprovalRecord(BaseModel):
    """Persisted human approval request and lifecycle state."""

    approval_id: UUID
    incident_id: UUID | None = None
    investigation_id: UUID | None = None
    requested_tool: str
    validated_arguments: dict[str, Any] = Field(default_factory=dict)
    arguments_hash: str
    action_description: str
    risk_level: RiskLevel
    requested_at: datetime
    expires_at: datetime
    approval_status: ApprovalStatus
    approver_id: str | None = None
    decision_at: datetime | None = None
    rejection_reason: str | None = None
    execution_result: dict[str, Any] | None = None
    executed_at: datetime | None = None


class ApprovalListResponse(BaseModel):
    """Response payload for GET /approvals and GET /approvals/pending."""

    items: list[ApprovalRecord]
    count: int


class ApproveActionRequest(BaseModel):
    """Optional payload when approving a pending action."""

    approver_id: str = Field(default="local-dev-operator", min_length=1, max_length=128)
    note: str | None = Field(default=None, max_length=500)


class RejectActionRequest(BaseModel):
    """Payload when rejecting a pending action."""

    approver_id: str = Field(default="local-dev-operator", min_length=1, max_length=128)
    reason: str = Field(..., min_length=1, max_length=500)


class AuditEventRecord(BaseModel):
    """Single hash-linked record in the PostgreSQL audit ledger."""

    sequence_id: int
    event_id: UUID
    event_type: str
    incident_id: UUID | None = None
    investigation_id: UUID | None = None
    actor: str
    timestamp: datetime
    action_summary: str
    decision: str
    relevant_references: dict[str, Any] = Field(default_factory=dict)
    previous_hash: str
    current_hash: str


class AuditListResponse(BaseModel):
    """Response payload for GET /audit."""

    items: list[AuditEventRecord]
    count: int


class AuditVerificationResult(BaseModel):
    """Result of verifying the hash chain across audit_ledger rows."""

    valid: bool
    total_events: int
    verified_events: int
    broken_at_sequence_id: int | None = None
    broken_event_id: UUID | None = None
    issues: list[str] = Field(default_factory=list)
    note: str = (
        "Hash chain provides database tamper detection; it does not prevent an administrator "
        "with direct database write access from rewriting the entire chain."
    )
