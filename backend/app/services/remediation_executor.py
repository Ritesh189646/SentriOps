"""Controlled Phase 7 remediation orchestrator & safe execution engine."""

from __future__ import annotations

import asyncio
import json
import subprocess
import threading
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import anyio

from app.config import Settings
from app.database import check_database_connection
from app.logging_config import get_logger, sanitize_structure, sanitize_text
from app.mcp.server import run_predefined_diagnostic
from app.metrics import get_request_metrics
from app.models.remediation import (
    ExecuteRemediationRequest,
    ProposeRemediationRequest,
    RemediationHistoryResponse,
    RemediationRecord,
    RemediationStatus,
)
from app.repositories.approval_repository import ApprovalRepository, get_approval_repository
from app.repositories.diagnosis_repository import DiagnosisRepository, get_diagnosis_repository
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.repositories.remediation_repository import (
    RemediationRepository,
    get_remediation_repository,
)
from app.services.approval_service import ApprovalService, get_approval_service
from app.services.audit_service import AuditService, get_audit_service
from app.services.evidence_indexing_service import IncidentNotFoundError
from app.services.health_service import read_dev_fault
from app.services.investigation_service import NoDiagnosisAvailableError
from app.services.recovery_verification_service import (
    RecoveryVerificationService,
    get_recovery_verification_service,
)
from app.services.remediation_planner import RemediationPlanner
from app.services.remediation_registry import RemediationRegistry, get_remediation_registry
from app.services.remediation_validator import (
    RemediationPolicyBlockedError,
    RemediationValidationError,
    RemediationValidator,
)
from app.services.safety_policy_service import (
    SafetyPolicyService,
    compute_arguments_hash,
    get_safety_policy_service,
)

logger = get_logger("remediation_executor")

_FIXED_COMPOSE_API_RESTART: tuple[str, ...] = ("restart", "api")


class RemediationConflictError(RuntimeError):
    """Raised on duplicate execution, concurrent run, unapproved/expired approval, or resolved incident."""


class ControlledApiRestartAdapter:
    """Safely executes predefined development API restart/reset without arbitrary container access."""

    def execute(self, settings: Settings, *, reason: str, timeout_seconds: float) -> dict[str, Any]:
        """Restart or safely reset only the predefined local development API service."""
        if settings.app_env == "production":
            raise RemediationPolicyBlockedError(
                "API restart remediation is blocked in production environment.",
                error_category="blocked_in_production",
            )

        mode = settings.remediation_api_restart_mode
        secrets = settings.get_all_secrets()
        clean_reason = sanitize_text(reason, secrets=secrets)

        if mode == "pending_manual":
            return {
                "pending_manual": True,
                "mode": "pending_manual",
                "target_service": "sentriops-api",
                "container_restarted": False,
                "runtime_reset_performed": False,
                "reason": clean_reason,
                "message": (
                    "Controlled API restart marked pending_manual; operator must restart the "
                    "predefined local 'api' service and invoke /remediation/{id}/verify."
                ),
            }

        if mode == "docker_compose":
            project_root = Path(__file__).resolve().parent.parent.parent.parent
            for base_cmd in (["docker", "compose"], ["docker-compose"]):
                try:
                    proc = subprocess.run(
                        [*base_cmd, *_FIXED_COMPOSE_API_RESTART],
                        cwd=project_root,
                        capture_output=True,
                        text=True,
                        timeout=timeout_seconds,
                        shell=False,
                        check=False,
                    )
                    output = sanitize_text(
                        (proc.stdout + "\n" + proc.stderr).strip(), secrets=secrets
                    )[:1000]
                    if proc.returncode != 0:
                        raise RuntimeError(
                            f"Docker Compose restart failed (exit={proc.returncode}): {output}"
                        )
                    return {
                        "mode": "docker_compose",
                        "target_service": "api",
                        "container_restarted": True,
                        "runtime_reset_performed": True,
                        "reason": clean_reason,
                        "output": output or "Restarted predefined api service",
                    }
                except FileNotFoundError:
                    continue
            raise RuntimeError(
                "Docker Compose binary is unavailable inside this runtime environment."
            )

        # Default safe local mode ('inprocess_reset'): resets transient worker state cleanly
        get_request_metrics().clear()
        cleared_dev_fault = False
        dev_fault = read_dev_fault(settings)
        if dev_fault is not None and settings.dev_fault_file:
            if bool(dev_fault.get("recoverable_by_restart", False)):
                try:
                    Path(settings.dev_fault_file).unlink(missing_ok=True)
                    cleared_dev_fault = True
                except OSError as exc:
                    raise RuntimeError(
                        f"Failed to clear recoverable dev fault marker ({type(exc).__name__})"
                    ) from exc

        return {
            "mode": "inprocess_reset",
            "target_service": "sentriops-api",
            "container_restarted": False,
            "runtime_reset_performed": True,
            "metrics_window_cleared": True,
            "recoverable_dev_fault_cleared": cleared_dev_fault,
            "reason": clean_reason,
            "note": (
                "Performed controlled in-process API runtime reset (Docker socket is intentionally "
                "disabled inside container)."
            ),
        }


class RemediationExecutor:
    """Orchestrates proposal, validation, Phase 6 approval gating, execution, and verification."""

    def __init__(
        self,
        *,
        incident_repository: IncidentRepository | None = None,
        diagnosis_repository: DiagnosisRepository | None = None,
        remediation_repository: RemediationRepository | None = None,
        approval_repository: ApprovalRepository | None = None,
        approval_service: ApprovalService | None = None,
        policy_service: SafetyPolicyService | None = None,
        audit_service: AuditService | None = None,
        registry: RemediationRegistry | None = None,
        validator: RemediationValidator | None = None,
        planner: RemediationPlanner | None = None,
        verification_service: RecoveryVerificationService | None = None,
        api_restart_adapter: ControlledApiRestartAdapter | None = None,
        action_runner: Callable[..., Awaitable[dict[str, Any]]] | None = None,
    ) -> None:
        self._incident_repo = (
            incident_repository if incident_repository is not None else get_incident_repository()
        )
        self._diagnosis_repo = (
            diagnosis_repository if diagnosis_repository is not None else get_diagnosis_repository()
        )
        self._remediation_repo = (
            remediation_repository
            if remediation_repository is not None
            else get_remediation_repository()
        )
        self._approval_repo = (
            approval_repository
            if approval_repository is not None
            else get_approval_repository()
        )
        self._approval_service = (
            approval_service if approval_service is not None else get_approval_service()
        )
        self._policy = (
            policy_service if policy_service is not None else get_safety_policy_service()
        )
        self._audit = audit_service if audit_service is not None else get_audit_service()
        self._registry = registry if registry is not None else get_remediation_registry()
        self._validator = (
            validator if validator is not None else RemediationValidator(registry=self._registry)
        )
        self._planner = (
            planner if planner is not None else RemediationPlanner(registry=self._registry)
        )
        self._verifier = (
            verification_service
            if verification_service is not None
            else get_recovery_verification_service()
        )
        self._api_restart_adapter = (
            api_restart_adapter
            if api_restart_adapter is not None
            else ControlledApiRestartAdapter()
        )
        self._custom_action_runner = action_runner
        self._locks_guard = threading.Lock()
        self._incident_locks: dict[UUID, threading.Lock] = {}

    def _get_incident_lock(self, incident_id: UUID) -> threading.Lock:
        with self._locks_guard:
            lock = self._incident_locks.get(incident_id)
            if lock is None:
                lock = threading.Lock()
                self._incident_locks[incident_id] = lock
            return lock

    def propose_remediation(
        self,
        settings: Settings,
        incident_id: UUID,
        request: ProposeRemediationRequest | None = None,
    ) -> RemediationRecord:
        """Load diagnosis & evidence, validate a predefined proposal, and enforce safety/approval."""
        incident = self._incident_repo.get_incident(settings, incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")
        if incident.status == "resolved":
            raise RemediationConflictError(
                f"Incident {incident_id} is already resolved; remediation proposal skipped."
            )

        diagnosis = self._diagnosis_repo.get_latest_diagnosis(settings, incident_id)
        if diagnosis is None:
            raise NoDiagnosisAvailableError(
                f"No validated diagnosis found for incident {incident_id}"
            )

        evidence = self._incident_repo.list_evidence(settings, incident_id) or []
        secrets = settings.get_all_secrets()
        req = request or ProposeRemediationRequest()

        candidate = self._planner.plan_proposal(
            settings,
            incident=incident,
            diagnosis=diagnosis,
            evidence=evidence,
            request=req,
        )

        # Evaluate hard safety policy BEFORE failing on unknown registry so blocked tools audit cleanly
        pre_policy = self._policy.evaluate_remediation(
            settings,
            action_id=candidate.action_id,
            validated_arguments=candidate.parameters,
            incident_id=incident_id,
        )
        if pre_policy.permanently_blocked or pre_policy.decision == "blocked":
            self._audit.record_event(
                settings,
                event_type="tool_rejected_by_policy",
                actor="safety_policy",
                action_summary=f"Blocked remediation proposal '{candidate.action_id}': {pre_policy.reason}",
                decision=pre_policy.decision,
                incident_id=incident_id,
                relevant_references={
                    "diagnosis_id": str(diagnosis.diagnosis_id),
                    "action_id": candidate.action_id,
                    "risk_level": pre_policy.risk_level,
                },
            )
            raise RemediationPolicyBlockedError(pre_policy.reason)

        # Validate schema, target service lock, and DB supporting_evidence_ids
        try:
            spec, validated_proposal = self._validator.validate_proposal(
                candidate, evidence, secrets=secrets
            )
        except RemediationValidationError as exc:
            self._audit.record_event(
                settings,
                event_type="remediation_rejected",
                actor="remediation_validator",
                action_summary=f"Rejected invalid remediation proposal: {exc}",
                decision="rejected",
                incident_id=incident_id,
                relevant_references={
                    "diagnosis_id": str(diagnosis.diagnosis_id),
                    "action_id": candidate.action_id,
                    "error_category": exc.error_category,
                },
            )
            raise

        self._audit.record_event(
            settings,
            event_type="remediation_proposed",
            actor=validated_proposal.model_provider or "remediation_planner",
            action_summary=(
                f"Proposed remediation '{spec.action_id}' ({spec.risk_level}) for incident {incident_id}"
            ),
            decision="proposed",
            incident_id=incident_id,
            relevant_references={
                "diagnosis_id": str(diagnosis.diagnosis_id),
                "action_id": spec.action_id,
                "supporting_evidence_ids": [
                    str(eid) for eid in validated_proposal.supporting_evidence_ids
                ],
            },
        )
        self._audit.record_event(
            settings,
            event_type="remediation_proposal_validated",
            actor="remediation_validator",
            action_summary=f"Validated remediation proposal '{spec.action_id}' and evidence references",
            decision="validated",
            incident_id=incident_id,
            relevant_references={
                "action_id": spec.action_id,
                "target_service": spec.target_service,
            },
        )
        self._audit.record_event(
            settings,
            event_type="safety_policy_evaluated",
            actor="safety_policy",
            action_summary=f"Policy evaluated '{spec.action_id}' as {pre_policy.risk_level} -> {pre_policy.decision}",
            decision=pre_policy.decision,
            incident_id=incident_id,
            relevant_references={
                "action_id": spec.action_id,
                "risk_level": pre_policy.risk_level,
                "approval_required": pre_policy.requires_approval,
            },
        )

        now = datetime.now(timezone.utc)
        remediation_id = uuid4()
        approval_id: UUID | None = None
        initial_status: RemediationStatus = "proposed"

        if pre_policy.decision == "approval_required":
            approval_record = self._approval_service.create_pending_approval(
                settings,
                incident_id=incident_id,
                investigation_id=None,
                tool_name=spec.action_id,
                validated_arguments=validated_proposal.parameters,
                action_description=f"[Remediation {remediation_id}] {spec.description}",
                risk_level=spec.risk_level,
            )
            approval_id = approval_record.approval_id
            initial_status = "awaiting_approval"
            validated_proposal = validated_proposal.model_copy(
                update={
                    "status": "awaiting_approval",
                    "recommended_next_step": "await_human_approval",
                }
            )
        elif candidate.status == "investigation_recommended":
            initial_status = "investigation_recommended"
            validated_proposal = validated_proposal.model_copy(
                update={
                    "status": "investigation_recommended",
                    "recommended_next_step": "further_investigation",
                }
            )
        else:
            validated_proposal = validated_proposal.model_copy(
                update={
                    "status": "proposed",
                    "recommended_next_step": "execute_remediation",
                }
            )

        pre_snapshot = self._verifier.capture_health_snapshot(settings, now=now)
        pre_evidence = {
            "health_snapshot": pre_snapshot.model_dump(mode="json"),
            "supporting_evidence_ids": [
                str(eid) for eid in validated_proposal.supporting_evidence_ids
            ],
        }

        record = RemediationRecord(
            remediation_id=remediation_id,
            incident_id=incident_id,
            diagnosis_id=diagnosis.diagnosis_id,
            action_id=spec.action_id,
            proposal=validated_proposal,
            approval_id=approval_id,
            status=initial_status,
            execution_status="not_started",
            pre_action_evidence=pre_evidence,
            created_at=now,
            updated_at=now,
        )
        self._remediation_repo.create_remediation(settings, record)
        return record

    async def _execute_registered_action(
        self,
        settings: Settings,
        *,
        remediation: RemediationRecord,
        validated_params: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        """Run the exact predefined remediation adapter with strict timeout."""
        if self._custom_action_runner is not None:
            return await asyncio.wait_for(
                self._custom_action_runner(
                    settings,
                    action_id=remediation.action_id,
                    parameters=validated_params,
                    remediation=remediation,
                ),
                timeout=timeout_seconds,
            )

        if remediation.action_id == "restart_api_service":
            return await asyncio.wait_for(
                anyio.to_thread.run_sync(
                    lambda: self._api_restart_adapter.execute(
                        settings,
                        reason=str(validated_params.get("reason", "Incident recovery")),
                        timeout_seconds=timeout_seconds,
                    )
                ),
                timeout=timeout_seconds,
            )

        if remediation.action_id == "rerun_diagnostic":
            check_name = str(validated_params.get("check_name", "database_ping"))
            return await asyncio.wait_for(
                anyio.to_thread.run_sync(run_predefined_diagnostic, check_name),
                timeout=timeout_seconds,
            )

        if remediation.action_id == "recheck_database_connectivity":
            db_status = await asyncio.wait_for(
                anyio.to_thread.run_sync(check_database_connection, settings),
                timeout=timeout_seconds,
            )
            return {
                "target_service": "sentriops-postgres",
                "database_connected": db_status.connected,
                "database_status": db_status.status,
                "error": sanitize_text(db_status.error, secrets=settings.get_all_secrets())
                if db_status.error
                else None,
            }

        raise RemediationValidationError(
            f"Unsupported remediation action '{remediation.action_id}'",
            error_category="unsupported_action",
        )

    async def execute_remediation(
        self,
        settings: Settings,
        remediation_id: UUID,
        request: ExecuteRemediationRequest | None = None,
    ) -> RemediationRecord:
        """Execute an authorized remediation safely, enforce Phase 6 approval, and verify recovery."""
        req = request or ExecuteRemediationRequest()
        secrets = settings.get_all_secrets()

        remediation = await anyio.to_thread.run_sync(
            self._remediation_repo.get_remediation, settings, remediation_id
        )
        if remediation is None:
            raise LookupError(f"Remediation {remediation_id} not found")

        inc_lock = self._get_incident_lock(remediation.incident_id)
        if not inc_lock.acquire(blocking=False):
            raise RemediationConflictError(
                f"Another remediation operation is already running for incident {remediation.incident_id}."
            )

        try:
            # Re-read inside incident lock to prevent TOCTOU races & duplicate execution loops
            remediation = await anyio.to_thread.run_sync(
                self._remediation_repo.get_remediation, settings, remediation_id
            )
            if remediation is None:
                raise LookupError(f"Remediation {remediation_id} not found")

            if remediation.execution_status != "not_started" or remediation.status in (
                "executing",
                "executed",
                "execution_failed",
                "recovered",
                "not_recovered",
                "partially_recovered",
                "verification_failed",
                "rejected",
            ):
                raise RemediationConflictError(
                    f"Remediation {remediation_id} cannot execute in state "
                    f"(status='{remediation.status}', execution_status='{remediation.execution_status}')."
                )

            if await anyio.to_thread.run_sync(
                self._remediation_repo.has_active_executing_for_incident,
                settings,
                remediation.incident_id,
            ):
                raise RemediationConflictError(
                    f"Concurrent remediation execution already active for incident {remediation.incident_id}."
                )

            incident = await anyio.to_thread.run_sync(
                self._incident_repo.get_incident, settings, remediation.incident_id
            )
            if incident is None:
                raise IncidentNotFoundError(f"Incident {remediation.incident_id} not found")
            if incident.status == "resolved":
                raise RemediationConflictError(
                    f"Incident {incident.id} has already recovered/resolved; stopping execution."
                )

            # Re-validate action registry & strict parameters
            pre_policy = self._policy.evaluate_remediation(
                settings,
                action_id=remediation.action_id,
                validated_arguments=remediation.proposal.parameters,
                incident_id=remediation.incident_id,
            )
            if pre_policy.permanently_blocked or pre_policy.decision == "blocked":
                await anyio.to_thread.run_sync(
                    lambda: self._audit.record_event(
                        settings,
                        event_type="tool_rejected_by_policy",
                        actor="safety_policy",
                        action_summary=f"Blocked execution of '{remediation.action_id}': {pre_policy.reason}",
                        decision="blocked",
                        incident_id=incident.id,
                        relevant_references={"remediation_id": str(remediation_id)},
                    )
                )
                raise RemediationPolicyBlockedError(pre_policy.reason)

            spec, validated_params = self._validator.validate_action_and_parameters(
                remediation.action_id,
                remediation.proposal.parameters,
                secrets=secrets,
            )

            # Phase 6 Approval & Argument Hash Verification Gate
            now = datetime.now(timezone.utc)
            approval_record = None
            if spec.approval_required or remediation.approval_id is not None:
                if remediation.approval_id is None:
                    raise RemediationConflictError(
                        f"Remediation '{spec.action_id}' requires a linked Phase 6 approval."
                    )
                approval_record = await anyio.to_thread.run_sync(
                    self._approval_repo.get_approval, settings, remediation.approval_id
                )
                if approval_record is None:
                    raise RemediationConflictError(
                        f"Linked approval {remediation.approval_id} not found."
                    )

                if approval_record.approval_status == "pending" and now >= approval_record.expires_at:
                    expired = approval_record.model_copy(update={"approval_status": "expired"})
                    await anyio.to_thread.run_sync(
                        self._approval_repo.update_approval, settings, expired
                    )
                    await anyio.to_thread.run_sync(
                        lambda: self._audit.record_event(
                            settings,
                            event_type="approval_expired",
                            actor="remediation_executor",
                            action_summary=f"Approval {approval_record.approval_id} expired before remediation execution",
                            decision="rejected",
                            incident_id=incident.id,
                            relevant_references={
                                "remediation_id": str(remediation_id),
                                "approval_id": str(approval_record.approval_id),
                            },
                        )
                    )
                    approval_record = expired

                exec_policy = self._policy.evaluate_remediation(
                    settings,
                    action_id=spec.action_id,
                    validated_arguments=validated_params,
                    incident_id=incident.id,
                    approval=approval_record,
                    now=now,
                )
                if exec_policy.permanently_blocked or exec_policy.decision == "blocked":
                    raise RemediationPolicyBlockedError(exec_policy.reason)
                if exec_policy.decision != "allow":
                    await anyio.to_thread.run_sync(
                        lambda: self._audit.record_event(
                            settings,
                            event_type="remediation_execution_blocked",
                            actor="safety_policy",
                            action_summary=f"Execution blocked by approval/policy check: {exec_policy.reason}",
                            decision=exec_policy.decision,
                            incident_id=incident.id,
                            relevant_references={
                                "remediation_id": str(remediation_id),
                                "approval_id": str(approval_record.approval_id),
                                "approval_status": approval_record.approval_status,
                            },
                        )
                    )
                    raise RemediationConflictError(exec_policy.reason)

            # Capture fresh pre-action health evidence & transition to executing
            pre_snapshot = await anyio.to_thread.run_sync(
                lambda: self._verifier.capture_health_snapshot(settings, now=now)
            )
            pre_evidence = {
                **(remediation.pre_action_evidence or {}),
                "health_snapshot": pre_snapshot.model_dump(mode="json"),
                "verified_arguments_hash": compute_arguments_hash(validated_params),
            }
            executing_rec = remediation.model_copy(
                update={
                    "status": "executing",
                    "execution_status": "executing",
                    "pre_action_evidence": pre_evidence,
                    "updated_at": now,
                }
            )
            await anyio.to_thread.run_sync(
                self._remediation_repo.update_remediation, settings, executing_rec
            )
            await anyio.to_thread.run_sync(
                lambda: self._audit.record_event(
                    settings,
                    event_type="remediation_execution_started",
                    actor=req.actor,
                    action_summary=(
                        f"Started controlled remediation '{spec.action_id}' on '{spec.target_service}'"
                    ),
                    decision="started",
                    incident_id=incident.id,
                    relevant_references={
                        "remediation_id": str(remediation_id),
                        "action_id": spec.action_id,
                        "approval_id": str(remediation.approval_id) if remediation.approval_id else None,
                    },
                )
            )

            # Execute exact approved action with strict timeout and zero retries on failure
            exec_status = "executed"
            exec_result: dict[str, Any] = {}
            rem_status: RemediationStatus = "executed"
            finished_at = datetime.now(timezone.utc)

            try:
                raw_out = await self._execute_registered_action(
                    settings,
                    remediation=executing_rec,
                    validated_params=validated_params,
                    timeout_seconds=spec.execution_timeout_seconds,
                )
                finished_at = datetime.now(timezone.utc)
                bounded_json = json.dumps(sanitize_structure(raw_out, secrets=secrets), default=str)
                if len(bounded_json) > settings.investigation_max_output_chars:
                    exec_result = {
                        "truncated": True,
                        "summary": sanitize_text(
                            bounded_json[: settings.investigation_max_output_chars],
                            secrets=secrets,
                        ),
                    }
                else:
                    exec_result = sanitize_structure(raw_out, secrets=secrets)

                if exec_result.get("pending_manual"):
                    exec_status = "pending_manual"
                    rem_status = "pending_manual"
            except (asyncio.TimeoutError, TimeoutError):
                finished_at = datetime.now(timezone.utc)
                exec_status = "timed_out"
                rem_status = "execution_failed"
                exec_result = {
                    "error_category": "timeout",
                    "error": f"Remediation '{spec.action_id}' timed out after {spec.execution_timeout_seconds}s",
                }
            except RemediationPolicyBlockedError:
                raise
            except Exception as exc:
                finished_at = datetime.now(timezone.utc)
                exec_status = "failed"
                rem_status = "execution_failed"
                exec_result = sanitize_structure(
                    {
                        "error_category": "execution_error",
                        "error": f"Remediation '{spec.action_id}' failed ({type(exc).__name__}): {exc}",
                    },
                    secrets=secrets,
                )

            post_exec_rec = executing_rec.model_copy(
                update={
                    "status": rem_status,
                    "execution_status": exec_status,  # type: ignore[arg-type]
                    "execution_result": exec_result,
                    "updated_at": finished_at,
                    "completed_at": finished_at if exec_status in ("failed", "timed_out") else None,
                }
            )
            await anyio.to_thread.run_sync(
                self._remediation_repo.update_remediation, settings, post_exec_rec
            )

            if approval_record is not None and exec_status in ("executed", "failed", "timed_out"):
                updated_approval = approval_record.model_copy(
                    update={
                        "approval_status": (
                            "executed" if exec_status == "executed" else "execution_failed"
                        ),
                        "execution_result": exec_result,
                        "executed_at": finished_at,
                    }
                )
                await anyio.to_thread.run_sync(
                    self._approval_repo.update_approval, settings, updated_approval
                )

            await anyio.to_thread.run_sync(
                lambda: self._audit.record_event(
                    settings,
                    event_type=(
                        "remediation_execution_completed"
                        if exec_status in ("executed", "pending_manual")
                        else "remediation_execution_failed"
                    ),
                    actor=req.actor,
                    action_summary=(
                        f"Remediation '{spec.action_id}' finished with execution_status='{exec_status}'"
                    ),
                    decision=exec_status,
                    incident_id=incident.id,
                    relevant_references={
                        "remediation_id": str(remediation_id),
                        "action_id": spec.action_id,
                        "execution_status": exec_status,
                    },
                )
            )

            if req.run_verification and exec_status != "rejected":
                return await anyio.to_thread.run_sync(
                    lambda: self._verifier.verify_remediation(
                        settings, remediation_id=remediation_id
                    )
                )

            return post_exec_rec
        finally:
            inc_lock.release()

    def verify_remediation(
        self, settings: Settings, remediation_id: UUID
    ) -> RemediationRecord:
        """Run an independent recovery verification pass for a remediation attempt."""
        return self._verifier.verify_remediation(settings, remediation_id=remediation_id)

    def get_remediation(self, settings: Settings, remediation_id: UUID) -> RemediationRecord:
        """Fetch a single remediation attempt by ID."""
        record = self._remediation_repo.get_remediation(settings, remediation_id)
        if record is None:
            raise LookupError(f"Remediation {remediation_id} not found")
        return record

    def list_incident_remediations(
        self,
        settings: Settings,
        incident_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> RemediationHistoryResponse:
        """List all remediation attempts for an incident newest first."""
        incident = self._incident_repo.get_incident(settings, incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"Incident {incident_id} not found")
        items = self._remediation_repo.list_for_incident(
            settings, incident_id, limit=limit, offset=offset
        )
        return RemediationHistoryResponse(incident_id=incident_id, items=items, count=len(items))


_REMEDIATION_EXECUTOR = RemediationExecutor()


def get_remediation_executor() -> RemediationExecutor:
    """Return the shared RemediationExecutor singleton."""
    return _REMEDIATION_EXECUTOR
