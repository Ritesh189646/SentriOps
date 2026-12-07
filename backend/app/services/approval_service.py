"""Human approval workflow service enforcing expiry, hash integrity, and gated execution."""

from __future__ import annotations

import hmac
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import anyio

from app.config import Settings
from app.mcp.executor import ToolExecutionService, get_tool_execution_service
from app.mcp.registry import ToolRegistry, UnknownToolError, get_tool_registry
from app.mcp.validators import ToolArgumentValidationError, ToolSchemaValidator
from app.models.safety import ApprovalListResponse, ApprovalRecord, ApprovalStatus
from app.repositories.approval_repository import ApprovalRepository, get_approval_repository
from app.repositories.remediation_repository import (
    RemediationPersistenceError,
    RemediationRepository,
    get_remediation_repository,
)
from app.repositories.service_testing_repository import (
    ServiceTestingPersistenceError,
    ServiceTestingRepository,
    get_service_testing_repository,
)
from app.services.audit_service import AuditService, get_audit_service
from app.services.remediation_registry import (
    RemediationRegistry,
    UnknownRemediationActionError,
    get_remediation_registry,
)
from app.services.remediation_validator import RemediationValidationError, RemediationValidator
from app.services.safety_policy_service import (
    SafetyPolicyService,
    compute_arguments_hash,
    get_safety_policy_service,
)


class ApprovalNotFoundError(LookupError):
    """Raised when an approval_id does not exist."""


class ApprovalUnauthorizedError(PermissionError):
    """Raised when optional APPROVAL_ADMIN_TOKEN validation fails."""


class ApprovalForbiddenError(PermissionError):
    """Raised when an action is permanently blocked by safety policy."""


class ApprovalConflictError(RuntimeError):
    """Raised on expired, duplicate, already-executed, or argument-tampered approvals."""


class ApprovalService:
    """Manages approval creation, human approve/reject decisions, and gated execution."""

    def __init__(
        self,
        *,
        repository: ApprovalRepository | None = None,
        policy_service: SafetyPolicyService | None = None,
        audit_service: AuditService | None = None,
        executor: ToolExecutionService | None = None,
        registry: ToolRegistry | None = None,
        remediation_registry: RemediationRegistry | None = None,
        remediation_repository: RemediationRepository | None = None,
        service_testing_repository: ServiceTestingRepository | None = None,
    ) -> None:
        self._repo = repository if repository is not None else get_approval_repository()
        self._policy = (
            policy_service if policy_service is not None else get_safety_policy_service()
        )
        self._audit = audit_service if audit_service is not None else get_audit_service()
        self._executor = executor if executor is not None else get_tool_execution_service()
        self._registry = registry if registry is not None else get_tool_registry()
        self._remediation_registry = (
            remediation_registry
            if remediation_registry is not None
            else get_remediation_registry()
        )
        self._remediation_repo = (
            remediation_repository
            if remediation_repository is not None
            else get_remediation_repository()
        )
        self._service_testing_repo = (
            service_testing_repository
            if service_testing_repository is not None
            else get_service_testing_repository()
        )
        self._schema_validator = ToolSchemaValidator()
        self._remediation_validator = RemediationValidator(registry=self._remediation_registry)

    @staticmethod
    def verify_optional_token(settings: Settings, provided_token: str | None) -> None:
        """Enforce X-Approval-Token if APPROVAL_ADMIN_TOKEN is configured."""
        configured = settings.get_approval_admin_token()
        if not configured:
            return
        if not provided_token or not hmac.compare_digest(provided_token.strip(), configured):
            raise ApprovalUnauthorizedError("Missing or invalid X-Approval-Token header")

    def create_pending_approval(
        self,
        settings: Settings,
        *,
        incident_id: UUID | None,
        investigation_id: UUID | None,
        tool_name: str,
        validated_arguments: dict[str, Any],
        action_description: str,
        risk_level: str,
    ) -> ApprovalRecord:
        """Create and persist a pending approval request with expiration TTL."""
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(minutes=settings.approval_expiry_minutes)
        record = ApprovalRecord(
            approval_id=uuid4(),
            incident_id=incident_id,
            investigation_id=investigation_id,
            requested_tool=tool_name,
            validated_arguments=validated_arguments,
            arguments_hash=compute_arguments_hash(validated_arguments),
            action_description=action_description,
            risk_level=risk_level,  # type: ignore[arg-type]
            requested_at=now,
            expires_at=expires_at,
            approval_status="pending",
        )
        self._repo.create_approval(settings, record)
        self._audit.record_event(
            settings,
            event_type="approval_requested",
            actor="safety_policy",
            action_summary=f"Created approval request {record.approval_id} for tool '{tool_name}'",
            decision="approval_required",
            incident_id=incident_id,
            investigation_id=investigation_id,
            relevant_references={
                "approval_id": str(record.approval_id),
                "tool_name": tool_name,
                "risk_level": risk_level,
                "arguments_hash": record.arguments_hash,
            },
        )
        return record

    def _refresh_if_expired(
        self, settings: Settings, approval: ApprovalRecord, now: datetime
    ) -> ApprovalRecord:
        if approval.approval_status == "pending" and now >= approval.expires_at:
            expired = approval.model_copy(update={"approval_status": "expired"})
            self._repo.update_approval(settings, expired)
            self._audit.record_event(
                settings,
                event_type="approval_expired",
                actor="approval_service",
                action_summary=f"Approval request {approval.approval_id} expired before decision",
                decision="rejected",
                incident_id=approval.incident_id,
                investigation_id=approval.investigation_id,
                relevant_references={
                    "approval_id": str(approval.approval_id),
                    "tool_name": approval.requested_tool,
                },
            )
            return expired
        return approval

    async def approve_and_execute(
        self,
        settings: Settings,
        *,
        approval_id: UUID,
        approver_id: str,
        provided_token: str | None = None,
    ) -> ApprovalRecord:
        """Approve a pending request, revalidate integrity & policy, and execute via gate."""
        self.verify_optional_token(settings, provided_token)

        approval = await anyio.to_thread.run_sync(self._repo.get_approval, settings, approval_id)
        if approval is None:
            raise ApprovalNotFoundError(f"Approval request {approval_id} not found")

        now = datetime.now(timezone.utc)
        approval = await anyio.to_thread.run_sync(
            self._refresh_if_expired, settings, approval, now
        )

        if approval.approval_status == "expired":
            raise ApprovalConflictError(f"Approval request {approval_id} has expired")
        if approval.approval_status != "pending":
            raise ApprovalConflictError(
                f"Approval request {approval_id} already has status '{approval.approval_status}'"
            )

        # Check if this approval is bound to a Phase 7 remediation or an MCP tool
        linked_remediation = None
        if self._remediation_repo is not None:
            try:
                linked_remediation = await anyio.to_thread.run_sync(
                    self._remediation_repo.get_by_approval_id, settings, approval_id
                )
            except RemediationPersistenceError:
                linked_remediation = None

        is_remediation_action = linked_remediation is not None or (
            self._remediation_registry.is_registered(approval.requested_tool)
            and not self._registry.is_registered(approval.requested_tool)
        )

        # Re-validate schema & argument hash integrity before granting approval
        if is_remediation_action:
            try:
                _spec, revalidated_args = self._remediation_validator.validate_action_and_parameters(
                    approval.requested_tool,
                    approval.validated_arguments,
                    secrets=settings.get_all_secrets(),
                )
            except RemediationValidationError as exc:
                raise ApprovalForbiddenError(str(exc)) from exc
        else:
            try:
                _spec, validated_model = self._schema_validator.validate(
                    approval.requested_tool, approval.validated_arguments, self._registry
                )
                revalidated_args = validated_model.model_dump(mode="json")
            except (UnknownToolError, ToolArgumentValidationError) as exc:
                raise ApprovalForbiddenError(str(exc)) from exc

        if compute_arguments_hash(revalidated_args) != approval.arguments_hash:
            raise ApprovalConflictError(
                "Approval invalidated: stored arguments do not match original arguments_hash"
            )

        # Mark approved first so SafetyPolicyService sees approval_status == 'approved'
        approved_record = approval.model_copy(
            update={
                "approval_status": "approved",
                "approver_id": approver_id,
                "decision_at": now,
            }
        )

        if is_remediation_action:
            policy = self._policy.evaluate_remediation(
                settings,
                action_id=approved_record.requested_tool,
                validated_arguments=revalidated_args,
                incident_id=approved_record.incident_id,
                approval=approved_record,
                now=now,
            )
        else:
            policy = self._policy.evaluate(
                settings,
                tool_name=approved_record.requested_tool,
                validated_arguments=revalidated_args,
                incident_id=approved_record.incident_id,
                approval=approved_record,
                now=now,
            )
        if policy.permanently_blocked or policy.decision == "blocked":
            raise ApprovalForbiddenError(policy.reason)
        if policy.decision != "allow":
            raise ApprovalConflictError(policy.reason)

        await anyio.to_thread.run_sync(self._repo.update_approval, settings, approved_record)
        await anyio.to_thread.run_sync(
            lambda: self._audit.record_event(
                settings,
                event_type="approval_granted",
                actor=approver_id,
                action_summary=(
                    f"Approval {approval_id} granted for tool '{approved_record.requested_tool}'"
                ),
                decision="allowed",
                incident_id=approved_record.incident_id,
                investigation_id=approved_record.investigation_id,
                relevant_references={
                    "approval_id": str(approval_id),
                    "tool_name": approved_record.requested_tool,
                    "arguments_hash": approved_record.arguments_hash,
                    "remediation_id": (
                        str(linked_remediation.remediation_id) if linked_remediation else None
                    ),
                },
            )
        )

        if is_remediation_action:
            # Phase 7 remediations stay 'approved' until POST /remediation/{id}/execute runs
            if linked_remediation is not None and linked_remediation.status == "awaiting_approval":
                updated_rem = linked_remediation.model_copy(
                    update={"status": "approved", "updated_at": now}
                )
                await anyio.to_thread.run_sync(
                    self._remediation_repo.update_remediation, settings, updated_rem
                )
            return approved_record

        if approved_record.requested_tool == "authorize_service_target":
            linked_service = None
            if self._service_testing_repo is not None:
                try:
                    linked_service = await anyio.to_thread.run_sync(
                        self._service_testing_repo.get_by_approval_id, settings, approval_id
                    )
                except ServiceTestingPersistenceError:
                    linked_service = None

            if linked_service is not None:
                updated_service = linked_service.model_copy(
                    update={"authorization_status": "approved", "updated_at": now}
                )
                await anyio.to_thread.run_sync(
                    self._service_testing_repo.update_service, settings, updated_service
                )

            authorized_record = approved_record.model_copy(
                update={
                    "approval_status": "executed",
                    "execution_result": {
                        "authorized": True,
                        "service_id": approved_record.validated_arguments.get("service_id"),
                        "base_url": approved_record.validated_arguments.get("base_url"),
                    },
                    "executed_at": now,
                }
            )
            await anyio.to_thread.run_sync(
                self._repo.update_approval, settings, authorized_record
            )
            await anyio.to_thread.run_sync(
                lambda: self._audit.record_event(
                    settings,
                    event_type="service_authorized",
                    actor=approver_id,
                    action_summary=(
                        f"Authorized Service Testing target '{approved_record.validated_arguments.get('name')}'"
                    ),
                    decision="approved",
                    relevant_references={
                        "approval_id": str(approval_id),
                        "service_id": approved_record.validated_arguments.get("service_id"),
                    },
                )
            )
            return authorized_record

        # Execute through the gated MCP ToolExecutionService
        exec_record = await self._executor.execute_approved_tool(
            settings,
            approval=approved_record,
            execution_id=uuid4(),
        )

        final_status: ApprovalStatus = (
            "executed" if exec_record.execution_status == "executed" else "execution_failed"
        )
        final_result = (
            exec_record.result_summary
            if exec_record.result_summary is not None
            else {
                "execution_status": exec_record.execution_status,
                "error_category": exec_record.error_category,
                "error_message": exec_record.error_message,
            }
        )
        final_record = approved_record.model_copy(
            update={
                "approval_status": final_status,
                "execution_result": final_result,
                "executed_at": exec_record.completed_at,
            }
        )
        await anyio.to_thread.run_sync(self._repo.update_approval, settings, final_record)
        return final_record

    async def reject_approval(
        self,
        settings: Settings,
        *,
        approval_id: UUID,
        approver_id: str,
        reason: str,
        provided_token: str | None = None,
    ) -> ApprovalRecord:
        """Reject a pending approval request without executing anything."""
        self.verify_optional_token(settings, provided_token)

        approval = await anyio.to_thread.run_sync(self._repo.get_approval, settings, approval_id)
        if approval is None:
            raise ApprovalNotFoundError(f"Approval request {approval_id} not found")

        now = datetime.now(timezone.utc)
        approval = await anyio.to_thread.run_sync(
            self._refresh_if_expired, settings, approval, now
        )

        if approval.approval_status == "expired":
            raise ApprovalConflictError(f"Approval request {approval_id} has expired")
        if approval.approval_status != "pending":
            raise ApprovalConflictError(
                f"Approval request {approval_id} already has status '{approval.approval_status}'"
            )

        rejected = approval.model_copy(
            update={
                "approval_status": "rejected",
                "approver_id": approver_id,
                "decision_at": now,
                "rejection_reason": reason,
            }
        )
        await anyio.to_thread.run_sync(self._repo.update_approval, settings, rejected)
        if self._remediation_repo is not None:
            try:
                linked_rem = await anyio.to_thread.run_sync(
                    self._remediation_repo.get_by_approval_id, settings, approval_id
                )
                if linked_rem is not None and linked_rem.execution_status == "not_started":
                    updated_rem = linked_rem.model_copy(
                        update={
                            "status": "rejected",
                            "execution_status": "rejected",
                            "updated_at": now,
                            "completed_at": now,
                        }
                    )
                    await anyio.to_thread.run_sync(
                        self._remediation_repo.update_remediation, settings, updated_rem
                    )
            except RemediationPersistenceError:
                pass
        if (
            self._service_testing_repo is not None
            and rejected.requested_tool == "authorize_service_target"
        ):
            try:
                linked_svc = await anyio.to_thread.run_sync(
                    self._service_testing_repo.get_by_approval_id, settings, approval_id
                )
                if linked_svc is not None and linked_svc.authorization_status == "pending_approval":
                    updated_svc = linked_svc.model_copy(
                        update={"authorization_status": "rejected", "updated_at": now}
                    )
                    await anyio.to_thread.run_sync(
                        self._service_testing_repo.update_service, settings, updated_svc
                    )
            except ServiceTestingPersistenceError:
                pass
        await anyio.to_thread.run_sync(
            lambda: self._audit.record_event(
                settings,
                event_type="approval_rejected",
                actor=approver_id,
                action_summary=(
                    f"Approval {approval_id} rejected for tool '{rejected.requested_tool}': {reason}"
                ),
                decision="rejected",
                incident_id=rejected.incident_id,
                investigation_id=rejected.investigation_id,
                relevant_references={
                    "approval_id": str(approval_id),
                    "tool_name": rejected.requested_tool,
                },
            )
        )
        return rejected

    def get_approval(self, settings: Settings, approval_id: UUID) -> ApprovalRecord:
        """Return a single approval request (refreshing expiry if needed)."""
        record = self._repo.get_approval(settings, approval_id)
        if record is None:
            raise ApprovalNotFoundError(f"Approval request {approval_id} not found")
        return self._refresh_if_expired(settings, record, datetime.now(timezone.utc))

    def list_approvals(
        self,
        settings: Settings,
        *,
        status: ApprovalStatus | None = None,
        incident_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> ApprovalListResponse:
        """List approval requests with automatic expiry refresh for pending items."""
        items = self._repo.list_approvals(
            settings, status=status, incident_id=incident_id, limit=limit, offset=offset
        )
        now = datetime.now(timezone.utc)
        refreshed = [self._refresh_if_expired(settings, item, now) for item in items]
        if status is not None:
            refreshed = [item for item in refreshed if item.approval_status == status]
        return ApprovalListResponse(items=refreshed, count=len(refreshed))


_APPROVAL_SERVICE = ApprovalService()


def get_approval_service() -> ApprovalService:
    """Return the shared ApprovalService singleton."""
    return _APPROVAL_SERVICE
