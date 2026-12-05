"""Server-controlled allowlist registry of predefined Phase 7 remediation actions."""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from pydantic import BaseModel

from app.models.remediation import (
    RecheckDatabaseArgs,
    RemediationActionDefinition,
    RerunDiagnosticArgs,
    RestartApiServiceArgs,
    TargetService,
)
from app.models.safety import RiskLevel


class UnknownRemediationActionError(LookupError):
    """Raised when an unknown or unregistered remediation action is requested."""


@dataclass(frozen=True)
class RegisteredRemediationSpec:
    """Immutable server-side specification of one approved remediation action."""

    action_id: str
    name: str
    description: str
    target_service: TargetService
    risk_level: RiskLevel
    args_model: type[BaseModel]
    preconditions: tuple[str, ...]
    approval_required: bool
    execution_timeout_seconds: float
    verification_procedure: tuple[str, ...]
    failure_handling: str

    def to_definition(self) -> RemediationActionDefinition:
        """Convert to public API definition schema."""
        return RemediationActionDefinition(
            action_id=self.action_id,
            name=self.name,
            description=self.description,
            target_service=self.target_service,
            risk_level=self.risk_level,
            required_parameters=self.args_model.model_json_schema(),
            preconditions=list(self.preconditions),
            approval_required=self.approval_required,
            execution_timeout_seconds=self.execution_timeout_seconds,
            verification_procedure=list(self.verification_procedure),
            failure_handling=self.failure_handling,
        )


_INITIAL_ACTIONS: tuple[RegisteredRemediationSpec, ...] = (
    RegisteredRemediationSpec(
        action_id="restart_api_service",
        name="Restart SentriOps API Service",
        description=(
            "Controlled restart/reset of the predefined local SentriOps development API "
            "service when unhealthy. Never accepts an arbitrary container or service name."
        ),
        target_service="sentriops-api",
        risk_level="MUTATING",
        args_model=RestartApiServiceArgs,
        preconditions=(
            "incident_is_open",
            "validated_diagnosis_exists",
            "human_approval_granted",
        ),
        approval_required=True,
        execution_timeout_seconds=20.0,
        verification_procedure=(
            "application_health_check",
            "database_connectivity_check",
            "monitoring_signals_check",
            "error_logs_check",
        ),
        failure_handling=(
            "Stop immediately without retrying mutating restart; preserve incident open status "
            "and record post-failure snapshot."
        ),
    ),
    RegisteredRemediationSpec(
        action_id="rerun_diagnostic",
        name="Re-run Predefined Diagnostic",
        description=(
            "Executes a fixed, read-only diagnostic check ('database_ping', 'migrations_status', "
            "or 'pytest_health_check') with bounded execution time and sanitized output."
        ),
        target_service="sentriops-api",
        risk_level="READ_ONLY",
        args_model=RerunDiagnosticArgs,
        preconditions=("incident_is_open",),
        approval_required=False,
        execution_timeout_seconds=15.0,
        verification_procedure=(
            "application_health_check",
            "database_connectivity_check",
            "monitoring_signals_check",
        ),
        failure_handling=(
            "Record diagnostic failure with sanitized error details; keep incident open."
        ),
    ),
    RegisteredRemediationSpec(
        action_id="recheck_database_connectivity",
        name="Re-check PostgreSQL Connectivity",
        description=(
            "Performs a read-only PostgreSQL connectivity probe without restarting the database, "
            "altering schema, or deleting data."
        ),
        target_service="sentriops-postgres",
        risk_level="READ_ONLY",
        args_model=RecheckDatabaseArgs,
        preconditions=("incident_is_open",),
        approval_required=False,
        execution_timeout_seconds=5.0,
        verification_procedure=(
            "database_connectivity_check",
            "application_health_check",
            "monitoring_signals_check",
        ),
        failure_handling=(
            "Record database connectivity failure cleanly without modifying database state; "
            "keep incident open."
        ),
    ),
)


class RemediationRegistry:
    """Immutable allowlist of predefined remediation actions."""

    def __init__(
        self,
        specs: tuple[RegisteredRemediationSpec, ...] = _INITIAL_ACTIONS,
    ) -> None:
        self._actions = MappingProxyType({spec.action_id: spec for spec in specs})

    def get(self, action_id: str) -> RegisteredRemediationSpec:
        """Return registered action spec or raise UnknownRemediationActionError."""
        spec = self._actions.get(action_id)
        if spec is None:
            raise UnknownRemediationActionError(
                f"Remediation action '{action_id}' is not in the allowlisted registry."
            )
        return spec

    def is_registered(self, action_id: str) -> bool:
        """Return True iff action_id is registered."""
        return action_id in self._actions

    def list_definitions(self) -> list[RemediationActionDefinition]:
        """Return public definitions for all registered remediation actions."""
        return [spec.to_definition() for spec in self._actions.values()]


_REMEDIATION_REGISTRY = RemediationRegistry()


def get_remediation_registry() -> RemediationRegistry:
    """Return the shared RemediationRegistry singleton."""
    return _REMEDIATION_REGISTRY
