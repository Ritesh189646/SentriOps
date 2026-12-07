"""Allowlisted engineering tool registry for controlled Phase 5 execution."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from pydantic import BaseModel

from app.models.mcp import (
    AuthorizeServiceTargetArgs,
    GetApplicationHealthArgs,
    GetIncidentDetailsArgs,
    GetIncidentEvidenceArgs,
    GetRecentApplicationLogsArgs,
    ProposeServiceRestartArgs,
    RunPredefinedDiagnosticArgs,
    RunRegisteredServiceTestArgs,
    ToolAccessMode,
    ToolDefinition,
    WriteDiagnosticMarkerArgs,
)
from app.models.safety import RiskLevel


class UnknownToolError(LookupError):
    """Raised when a caller requests a tool not in the explicit allowlist."""


@dataclass(frozen=True)
class RegisteredToolSpec:
    """Immutable specification of an allowlisted engineering tool."""

    name: str
    description: str
    access_mode: ToolAccessMode
    requires_approval: bool
    args_model: type[BaseModel]
    risk_level: RiskLevel = "READ_ONLY"
    timeout_seconds: float = 10.0

    def to_definition(self) -> ToolDefinition:
        return ToolDefinition(
            name=self.name,
            description=self.description,
            access_mode=self.access_mode,
            risk_level=self.risk_level,
            requires_approval=self.requires_approval,
            timeout_seconds=self.timeout_seconds,
            parameters_schema=self.args_model.model_json_schema(),
        )


_INITIAL_SPECS: tuple[RegisteredToolSpec, ...] = (
    RegisteredToolSpec(
        name="get_application_health",
        description=(
            "Read-only check returning current FastAPI application health, "
            "PostgreSQL connectivity, and service status."
        ),
        access_mode="read_only",
        requires_approval=False,
        args_model=GetApplicationHealthArgs,
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="get_incident_details",
        description=(
            "Read-only lookup returning incident metadata, severity, current status, "
            "and detection/recovery timestamps from PostgreSQL."
        ),
        access_mode="read_only",
        requires_approval=False,
        args_model=GetIncidentDetailsArgs,
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="get_incident_evidence",
        description=(
            "Read-only lookup returning sanitized Phase 2 evidence IDs, types, "
            "sources, and structured content for an incident."
        ),
        access_mode="read_only",
        requires_approval=False,
        args_model=GetIncidentEvidenceArgs,
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="get_recent_application_logs",
        description=(
            "Read-only bounded retrieval of recent sanitized application log lines "
            "within a validated time window (minutes) and optional severity level."
        ),
        access_mode="read_only",
        requires_approval=False,
        args_model=GetRecentApplicationLogsArgs,
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="run_predefined_diagnostic",
        description=(
            "Read-only execution of a fixed allowlisted diagnostic check "
            "('database_ping', 'migrations_status', or 'pytest_health_check') with timeout."
        ),
        access_mode="read_only",
        requires_approval=False,
        args_model=RunPredefinedDiagnosticArgs,
        timeout_seconds=15.0,
    ),
    RegisteredToolSpec(
        name="write_diagnostic_marker",
        description=(
            "Controlled mutating test action that writes a sanitized diagnostic marker "
            "file into the dedicated diagnostic_marker_dir. Requires explicit human approval."
        ),
        access_mode="mutating",
        requires_approval=True,
        args_model=WriteDiagnosticMarkerArgs,
        risk_level="MUTATING",
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="propose_service_restart",
        description=(
            "Gated mutating dry-run action proposal (requires explicit human approval). "
            "Never executes a real container restart; returns a dry-run preview only."
        ),
        access_mode="mutating",
        requires_approval=True,
        args_model=ProposeServiceRestartArgs,
        risk_level="MUTATING",
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="authorize_service_target",
        description=(
            "Human approval gate authorizing a registered website or API endpoint for safe "
            "read-only health, HTTP status, latency, and SSL checks."
        ),
        access_mode="mutating",
        requires_approval=True,
        args_model=AuthorizeServiceTargetArgs,
        risk_level="MUTATING",
        timeout_seconds=5.0,
    ),
    RegisteredToolSpec(
        name="run_registered_service_test",
        description=(
            "Read-only execution of safe health, HTTP status, latency, and SSL checks against "
            "a pre-approved Service Testing target registered in PostgreSQL."
        ),
        access_mode="read_only",
        requires_approval=False,
        args_model=RunRegisteredServiceTestArgs,
        risk_level="READ_ONLY",
        timeout_seconds=15.0,
    ),
)


class ToolRegistry:
    """Immutable allowlist of engineering tools exposed to the diagnosis agent."""

    def __init__(self, specs: tuple[RegisteredToolSpec, ...] = _INITIAL_SPECS) -> None:
        self._tools = MappingProxyType({spec.name: spec for spec in specs})

    def get(self, tool_name: str) -> RegisteredToolSpec:
        """Return the RegisteredToolSpec for tool_name or raise UnknownToolError."""
        spec = self._tools.get(tool_name)
        if spec is None:
            raise UnknownToolError(f"Tool '{tool_name}' is not in the allowlisted registry")
        return spec

    def is_registered(self, tool_name: str) -> bool:
        """Return True iff tool_name is in the allowlisted registry."""
        return tool_name in self._tools

    def list_definitions(self) -> list[ToolDefinition]:
        """Return public definitions for all registered tools."""
        return [spec.to_definition() for spec in self._tools.values()]


_TOOL_REGISTRY = ToolRegistry()


def get_tool_registry() -> ToolRegistry:
    """Return the shared immutable ToolRegistry singleton."""
    return _TOOL_REGISTRY
