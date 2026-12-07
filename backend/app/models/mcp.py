"""Pydantic schemas for Phase 5 MCP tool registry, execution, and investigations."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.models.safety import RiskLevel

ToolAccessMode = Literal["read_only", "mutating"]
ExecutionStatus = Literal[
    "requested",
    "rejected",
    "executed",
    "failed",
    "timed_out",
    "approval_required",
]


class GetApplicationHealthArgs(BaseModel):
    """Arguments for get_application_health (none required)."""

    model_config = ConfigDict(extra="forbid")


class GetIncidentDetailsArgs(BaseModel):
    """Arguments for get_incident_details."""

    model_config = ConfigDict(extra="forbid")
    incident_id: UUID


class GetIncidentEvidenceArgs(BaseModel):
    """Arguments for get_incident_evidence."""

    model_config = ConfigDict(extra="forbid")
    incident_id: UUID
    limit: int = Field(default=20, ge=1, le=50)


class GetRecentApplicationLogsArgs(BaseModel):
    """Arguments for get_recent_application_logs with bounded size and time range."""

    model_config = ConfigDict(extra="forbid")
    limit: int = Field(default=30, ge=1, le=200)
    minutes: int = Field(default=60, ge=1, le=1440)
    level: Literal["ALL", "INFO", "WARNING", "ERROR", "CRITICAL"] = "ALL"


class RunPredefinedDiagnosticArgs(BaseModel):
    """Arguments for run_predefined_diagnostic (fixed allowlisted checks only)."""

    model_config = ConfigDict(extra="forbid")
    check_name: Literal["database_ping", "migrations_status", "pytest_health_check"]


class ProposeServiceRestartArgs(BaseModel):
    """Dry-run / gated mutating action stub deferred to Phase 6 approval."""

    model_config = ConfigDict(extra="forbid")
    service_name: Literal["api", "postgres"]
    reason: str = Field(..., min_length=3, max_length=400)
    dry_run: bool = True


class WriteDiagnosticMarkerArgs(BaseModel):
    """Controlled harmless mutating test action writing a marker in diagnostic_marker_dir."""

    model_config = ConfigDict(extra="forbid")
    incident_id: UUID
    marker_name: str = Field(..., pattern=r"^[A-Za-z0-9_-]{1,64}$")
    note: str = Field(..., min_length=1, max_length=200)


class AuthorizeServiceTargetArgs(BaseModel):
    """Human authorization gate for registering an external service testing target."""

    model_config = ConfigDict(extra="forbid")
    service_id: UUID
    name: str = Field(..., min_length=2, max_length=128)
    base_url: str = Field(..., min_length=8, max_length=512)
    health_path: str = Field(..., min_length=1, max_length=256)
    authorized_by: str = Field(..., min_length=2, max_length=128)


class RunRegisteredServiceTestArgs(BaseModel):
    """Read-only allowlisted MCP check on a pre-authorized Service Testing target."""

    model_config = ConfigDict(extra="forbid")
    service_id: UUID


class ToolDefinition(BaseModel):
    """Public metadata for an allowlisted MCP engineering tool."""

    name: str
    description: str
    access_mode: ToolAccessMode
    risk_level: RiskLevel = "READ_ONLY"
    requires_approval: bool
    timeout_seconds: float
    parameters_schema: dict[str, Any]


class ToolListResponse(BaseModel):
    """Response payload for GET /tools."""

    tools: list[ToolDefinition]
    count: int


class ToolExecutionRecord(BaseModel):
    """Structured record of one requested/validated/executed tool call."""

    execution_id: UUID
    investigation_id: UUID | None = None
    incident_id: UUID
    tool_name: str
    validated_arguments: dict[str, Any] = Field(default_factory=dict)
    execution_status: ExecutionStatus
    started_at: datetime
    completed_at: datetime
    result_summary: dict[str, Any] | None = None
    error_category: str | None = None
    error_message: str | None = None
    dry_run: bool = False


class ToolCallArguments(BaseModel):
    """Typed optional tool arguments compatible with Gemini Developer API structured output."""

    incident_id: str | None = None
    limit: int | None = None
    minutes: int | None = None
    level: str | None = None
    check_name: str | None = None
    service_name: str | None = None
    reason: str | None = None
    dry_run: bool | None = None
    marker_name: str | None = None
    note: str | None = None

    def to_raw_dict(self) -> dict[str, Any]:
        """Convert non-None fields into a raw dictionary for ToolSchemaValidator."""
        return self.model_dump(exclude_none=True)


class GeminiToolPlannerOutput(BaseModel):
    """Structured response contract from Gemini during controlled tool-calling."""

    action: Literal["call_tool", "complete_investigation"]
    tool_name: str | None = None
    arguments: ToolCallArguments = Field(default_factory=ToolCallArguments)
    rationale: str = Field(..., min_length=1, max_length=1000)
    final_summary: str | None = Field(default=None, max_length=2000)
    key_findings: list[str] = Field(default_factory=list)
    evidence_and_tool_references: list[str] = Field(default_factory=list)
    uncertainty: str | None = Field(default=None, max_length=1500)
    recommended_next_steps: list[str] = Field(default_factory=list)


class InvestigationRecord(BaseModel):
    """Persisted summary of a Phase 5 controlled investigation."""

    investigation_id: UUID
    incident_id: UUID
    diagnosis_id: UUID | None = None
    status: Literal["completed", "approval_required", "failed"]
    summary: str
    key_findings: list[str] = Field(default_factory=list)
    evidence_and_tool_references: list[str] = Field(default_factory=list)
    uncertainty: str
    recommended_next_steps: list[str] = Field(default_factory=list)
    tool_calls_count: int
    executions: list[ToolExecutionRecord] = Field(default_factory=list)
    model_provider: str
    model_name: str
    started_at: datetime
    completed_at: datetime


class ToolExecutionHistoryResponse(BaseModel):
    """Response payload for GET /investigation/{incident_id}/executions."""

    incident_id: UUID
    items: list[ToolExecutionRecord]
    count: int
