"""Controlled MCP tool execution enforcing schema, policy, approval gate, and audit."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import anyio

from app.config import Settings
from app.logging_config import get_logger, sanitize_structure, sanitize_text
from app.mcp.client_manager import MCPClientManager, MCPTransportError, get_mcp_client_manager
from app.mcp.registry import ToolRegistry, UnknownToolError, get_tool_registry
from app.mcp.validators import (
    ToolArgumentValidationError,
    ToolResultValidationError,
    ToolResultValidator,
    ToolSchemaValidator,
)
from app.models.mcp import ToolExecutionRecord
from app.models.safety import ApprovalRecord
from app.repositories.approval_repository import (
    ApprovalPersistenceError,
    ApprovalRepository,
    get_approval_repository,
)
from app.services.audit_service import AuditService, get_audit_service
from app.services.safety_policy_service import (
    SafetyPolicyService,
    compute_arguments_hash,
    get_safety_policy_service,
)

logger = get_logger("tool_executor")


class ToolExecutionService:
    """Enforces: Schema validation -> Policy evaluation -> Approval check -> MCP -> Audit."""

    def __init__(
        self,
        *,
        registry: ToolRegistry | None = None,
        schema_validator: ToolSchemaValidator | None = None,
        result_validator: ToolResultValidator | None = None,
        client_manager: MCPClientManager | None = None,
        policy_service: SafetyPolicyService | None = None,
        approval_repository: ApprovalRepository | None = None,
        audit_service: AuditService | None = None,
    ) -> None:
        self._registry = registry if registry is not None else get_tool_registry()
        self._schema_validator = (
            schema_validator if schema_validator is not None else ToolSchemaValidator()
        )
        self._result_validator = (
            result_validator if result_validator is not None else ToolResultValidator()
        )
        self._client_manager = (
            client_manager if client_manager is not None else get_mcp_client_manager()
        )
        self._policy = (
            policy_service if policy_service is not None else get_safety_policy_service()
        )
        self._approval_repo = (
            approval_repository
            if approval_repository is not None
            else get_approval_repository()
        )
        self._audit = audit_service if audit_service is not None else get_audit_service()

    def _audit_best_effort(
        self,
        settings: Settings,
        *,
        event_type: str,
        actor: str,
        action_summary: str,
        decision: str,
        incident_id: UUID,
        investigation_id: UUID | None,
        relevant_references: dict[str, Any],
    ) -> None:
        self._audit.record_event(
            settings,
            event_type=event_type,
            actor=actor,
            action_summary=action_summary,
            decision=decision,
            incident_id=incident_id,
            investigation_id=investigation_id,
            relevant_references=relevant_references,
        )

    async def execute_approved_tool(
        self,
        settings: Settings,
        *,
        approval: ApprovalRecord,
        execution_id: UUID,
    ) -> ToolExecutionRecord:
        """Execute a human-approved action through the full validation & policy gate."""
        return await self.execute_tool(
            settings,
            execution_id=execution_id,
            investigation_id=approval.investigation_id or approval.approval_id,
            incident_id=approval.incident_id,
            tool_name=approval.requested_tool,
            raw_arguments=approval.validated_arguments,
            approval=approval,
            actor=approval.approver_id or "human_operator",
        )

    async def execute_tool(
        self,
        settings: Settings,
        *,
        execution_id: UUID,
        investigation_id: UUID | None,
        incident_id: UUID,
        tool_name: str,
        raw_arguments: Any,
        prior_executions_count: int = 0,
        approval: ApprovalRecord | None = None,
        actor: str = "investigation_agent",
    ) -> ToolExecutionRecord:
        """Run the full gated MCP execution pipeline and record audit events."""
        started_at = datetime.now(timezone.utc)
        secrets = settings.get_all_secrets()
        safe_raw_args = (
            sanitize_structure(raw_arguments, secrets=secrets)
            if isinstance(raw_arguments, dict)
            else {}
        )

        # Audit: tool requested
        await anyio.to_thread.run_sync(
            lambda: self._audit_best_effort(
                settings,
                event_type="tool_requested",
                actor=actor,
                action_summary=f"Tool '{tool_name}' requested",
                decision="recorded",
                incident_id=incident_id,
                investigation_id=investigation_id,
                relevant_references={"execution_id": str(execution_id), "tool_name": tool_name},
            )
        )

        # 1. Registry + schema validation (also catch blocked tools cleanly via policy)
        try:
            spec, validated_model = self._schema_validator.validate(
                tool_name, raw_arguments, self._registry
            )
            validated_args = sanitize_structure(
                validated_model.model_dump(mode="json"), secrets=secrets
            )
        except UnknownToolError as exc:
            policy = self._policy.evaluate(
                settings,
                tool_name=tool_name,
                validated_arguments=safe_raw_args,
                incident_id=incident_id,
                prior_executions_count=prior_executions_count,
                approval=approval,
            )
            completed_at = datetime.now(timezone.utc)
            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="tool_rejected_by_policy",
                    actor="safety_policy",
                    action_summary=f"Rejected unregistered/blocked tool '{tool_name}'",
                    decision=policy.decision,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={
                        "execution_id": str(execution_id),
                        "tool_name": tool_name,
                        "risk_level": policy.risk_level,
                    },
                )
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=tool_name,
                validated_arguments=safe_raw_args,
                execution_status="rejected",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=None,
                error_category="unknown_tool",
                error_message=sanitize_text(str(exc), secrets=secrets),
                dry_run=False,
            )
        except ToolArgumentValidationError as exc:
            completed_at = datetime.now(timezone.utc)
            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="tool_rejected_by_policy",
                    actor="schema_validator",
                    action_summary=f"Rejected invalid arguments for tool '{tool_name}'",
                    decision="rejected",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={"execution_id": str(execution_id), "tool_name": tool_name},
                )
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=tool_name,
                validated_arguments=safe_raw_args,
                execution_status="rejected",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=None,
                error_category="invalid_arguments",
                error_message=sanitize_text(str(exc), secrets=secrets),
                dry_run=False,
            )

        # 2. Policy evaluation & approval check
        policy = self._policy.evaluate(
            settings,
            tool_name=spec.name,
            validated_arguments=validated_args,
            incident_id=incident_id,
            prior_executions_count=prior_executions_count,
            approval=approval,
        )
        await anyio.to_thread.run_sync(
            lambda: self._audit_best_effort(
                settings,
                event_type="safety_policy_evaluated",
                actor="safety_policy",
                action_summary=(
                    f"Policy evaluated '{spec.name}' as {policy.risk_level} -> {policy.decision}"
                ),
                decision=policy.decision,
                incident_id=incident_id,
                investigation_id=investigation_id,
                relevant_references={
                    "execution_id": str(execution_id),
                    "tool_name": spec.name,
                    "risk_level": policy.risk_level,
                    "permanently_blocked": policy.permanently_blocked,
                },
            )
        )

        if policy.decision in ("blocked", "rejected"):
            completed_at = datetime.now(timezone.utc)
            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="tool_rejected_by_policy",
                    actor="safety_policy",
                    action_summary=f"Policy blocked/rejected '{spec.name}': {policy.reason}",
                    decision=policy.decision,
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={
                        "execution_id": str(execution_id),
                        "tool_name": spec.name,
                        "risk_level": policy.risk_level,
                    },
                )
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=spec.name,
                validated_arguments=validated_args,
                execution_status="rejected",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=None,
                error_category="blocked_by_policy" if policy.permanently_blocked else "policy_rejected",
                error_message=sanitize_text(policy.reason, secrets=secrets),
                dry_run=False,
            )

        if policy.decision == "approval_required":
            completed_at = datetime.now(timezone.utc)
            approval_id = uuid4()
            expires_at = completed_at + timedelta(minutes=settings.approval_expiry_minutes)
            pending_approval = ApprovalRecord(
                approval_id=approval_id,
                incident_id=incident_id,
                investigation_id=investigation_id,
                requested_tool=spec.name,
                validated_arguments=validated_args,
                arguments_hash=compute_arguments_hash(validated_args),
                action_description=f"{spec.description} (tool={spec.name})",
                risk_level=policy.risk_level,
                requested_at=completed_at,
                expires_at=expires_at,
                approval_status="pending",
            )
            persisted_approval = True
            try:
                await anyio.to_thread.run_sync(
                    self._approval_repo.create_approval, settings, pending_approval
                )
            except ApprovalPersistenceError as exc:
                persisted_approval = False
                logger.warning(
                    "Could not persist pending approval %s (%s)",
                    approval_id,
                    type(exc).__name__,
                )

            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="approval_requested",
                    actor="safety_policy",
                    action_summary=f"Approval required for '{spec.name}' (approval_id={approval_id})",
                    decision="approval_required",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={
                        "approval_id": str(approval_id),
                        "execution_id": str(execution_id),
                        "tool_name": spec.name,
                        "risk_level": policy.risk_level,
                        "arguments_hash": pending_approval.arguments_hash,
                    },
                )
            )
            preview_summary = sanitize_structure(
                {
                    "status": "approval_required",
                    "approval_id": str(approval_id),
                    "approval_persisted": persisted_approval,
                    "expires_at": expires_at.isoformat(),
                    "risk_level": policy.risk_level,
                    "dry_run": True,
                    "real_change_performed": False,
                    "tool_name": spec.name,
                    "proposed_arguments": validated_args,
                    "message": (
                        f"Action '{spec.name}' requires explicit human approval "
                        f"(approval_id={approval_id}). No system change was executed."
                    ),
                },
                secrets=secrets,
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=spec.name,
                validated_arguments=validated_args,
                execution_status="approval_required",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=preview_summary,
                error_category=None,
                error_message=None,
                dry_run=True,
            )

        # 3. Execute permitted tool via MCP client manager & sanitize result
        try:
            raw_result = await self._client_manager.call_tool(
                settings,
                tool_name=spec.name,
                arguments=validated_args,
                timeout_seconds=spec.timeout_seconds,
            )
            sanitized_result = self._result_validator.validate_and_sanitize(
                settings, spec.name, raw_result
            )
            completed_at = datetime.now(timezone.utc)
            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="tool_executed",
                    actor=actor,
                    action_summary=f"Executed allowlisted tool '{spec.name}'",
                    decision="executed",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={
                        "execution_id": str(execution_id),
                        "tool_name": spec.name,
                        "risk_level": policy.risk_level,
                        "approval_id": str(approval.approval_id) if approval else None,
                    },
                )
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=spec.name,
                validated_arguments=validated_args,
                execution_status="executed",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=sanitized_result,
                error_category=None,
                error_message=None,
                dry_run=False,
            )
        except (asyncio.TimeoutError, TimeoutError):
            completed_at = datetime.now(timezone.utc)
            timeout_s = min(spec.timeout_seconds, settings.mcp_tool_timeout_seconds)
            err_msg = f"Tool '{spec.name}' timed out after {timeout_s}s"
            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="tool_execution_failed",
                    actor=actor,
                    action_summary=err_msg,
                    decision="failed",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={
                        "execution_id": str(execution_id),
                        "tool_name": spec.name,
                        "error_category": "timeout",
                    },
                )
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=spec.name,
                validated_arguments=validated_args,
                execution_status="timed_out",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=None,
                error_category="timeout",
                error_message=err_msg,
                dry_run=False,
            )
        except (MCPTransportError, ToolResultValidationError, Exception) as exc:
            completed_at = datetime.now(timezone.utc)
            safe_err = sanitize_text(
                f"Tool '{spec.name}' failed ({type(exc).__name__}): {exc}",
                secrets=secrets,
            )
            await anyio.to_thread.run_sync(
                lambda: self._audit_best_effort(
                    settings,
                    event_type="tool_execution_failed",
                    actor=actor,
                    action_summary=f"Tool '{spec.name}' failed ({type(exc).__name__})",
                    decision="failed",
                    incident_id=incident_id,
                    investigation_id=investigation_id,
                    relevant_references={
                        "execution_id": str(execution_id),
                        "tool_name": spec.name,
                        "error_category": "execution_error",
                    },
                )
            )
            return ToolExecutionRecord(
                execution_id=execution_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                tool_name=spec.name,
                validated_arguments=validated_args,
                execution_status="failed",
                started_at=started_at,
                completed_at=completed_at,
                result_summary=None,
                error_category="execution_error",
                error_message=safe_err,
                dry_run=False,
            )


_TOOL_EXECUTION_SERVICE = ToolExecutionService()


def get_tool_execution_service() -> ToolExecutionService:
    """Return the shared ToolExecutionService singleton."""
    return _TOOL_EXECUTION_SERVICE
