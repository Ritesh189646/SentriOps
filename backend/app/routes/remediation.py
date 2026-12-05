"""API endpoints for Phase 7 controlled remediation and independent recovery verification."""

from __future__ import annotations

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query

from app.config import Settings, get_settings
from app.models.remediation import (
    ExecuteRemediationRequest,
    ProposeRemediationRequest,
    RemediationActionListResponse,
    RemediationHistoryResponse,
    RemediationRecord,
)
from app.repositories.approval_repository import ApprovalPersistenceError
from app.repositories.diagnosis_repository import DiagnosisPersistenceError
from app.repositories.remediation_repository import RemediationPersistenceError
from app.services.evidence_indexing_service import IncidentNotFoundError
from app.services.gemini_service import (
    GeminiInvalidResponseError,
    GeminiMissingAPIKeyError,
    GeminiUnavailableError,
)
from app.services.investigation_service import NoDiagnosisAvailableError
from app.services.remediation_executor import (
    RemediationConflictError,
    RemediationExecutor,
    get_remediation_executor,
)
from app.services.remediation_registry import RemediationRegistry, get_remediation_registry
from app.services.remediation_validator import (
    RemediationPolicyBlockedError,
    RemediationValidationError,
)

router = APIRouter(prefix="/remediation", tags=["remediation"])


@router.get("/actions", response_model=RemediationActionListResponse)
def list_registered_remediation_actions(
    registry: RemediationRegistry = Depends(get_remediation_registry),
) -> RemediationActionListResponse:
    """List server-registered allowlisted remediation actions."""
    actions = registry.list_definitions()
    return RemediationActionListResponse(actions=actions, count=len(actions))


@router.post("/{incident_id}/propose", response_model=RemediationRecord)
async def propose_remediation(
    incident_id: UUID,
    body: ProposeRemediationRequest | None = None,
    settings: Settings = Depends(get_settings),
    executor: RemediationExecutor = Depends(get_remediation_executor),
) -> RemediationRecord:
    """Propose and validate a controlled remediation bound to diagnosis and evidence."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: executor.propose_remediation(settings, incident_id, body)
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except NoDiagnosisAvailableError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RemediationValidationError as exc:
        raise HTTPException(
            status_code=422, detail=f"{exc.error_category}: {exc}"
        ) from exc
    except RemediationPolicyBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RemediationConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (GeminiMissingAPIKeyError, GeminiUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=f"{exc.error_category}: {exc}") from exc
    except GeminiInvalidResponseError as exc:
        raise HTTPException(status_code=502, detail=f"{exc.error_category}: {exc}") from exc
    except (
        RemediationPersistenceError,
        DiagnosisPersistenceError,
        ApprovalPersistenceError,
    ) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/{remediation_id}/execute", response_model=RemediationRecord)
async def execute_remediation(
    remediation_id: UUID,
    body: ExecuteRemediationRequest | None = None,
    settings: Settings = Depends(get_settings),
    executor: RemediationExecutor = Depends(get_remediation_executor),
) -> RemediationRecord:
    """Execute a validated remediation after enforcing Phase 6 approval and safety gates."""
    try:
        return await executor.execute_remediation(settings, remediation_id, body)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RemediationValidationError as exc:
        raise HTTPException(
            status_code=422, detail=f"{exc.error_category}: {exc}"
        ) from exc
    except RemediationPolicyBlockedError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except RemediationConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (RemediationPersistenceError, ApprovalPersistenceError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/{remediation_id}/verify", response_model=RemediationRecord)
async def verify_remediation_recovery(
    remediation_id: UUID,
    settings: Settings = Depends(get_settings),
    executor: RemediationExecutor = Depends(get_remediation_executor),
) -> RemediationRecord:
    """Run an independent recovery verification pass and resolve only if verified."""
    try:
        return await anyio.to_thread.run_sync(
            executor.verify_remediation, settings, remediation_id
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RemediationValidationError as exc:
        raise HTTPException(
            status_code=422, detail=f"{exc.error_category}: {exc}"
        ) from exc
    except RemediationPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/incident/{incident_id}", response_model=RemediationHistoryResponse)
async def get_remediations_for_incident(
    incident_id: UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    executor: RemediationExecutor = Depends(get_remediation_executor),
) -> RemediationHistoryResponse:
    """Explicit route returning chronological remediation history for an incident."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: executor.list_incident_remediations(
                settings, incident_id, limit=limit, offset=offset
            )
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RemediationPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/item/{remediation_id}", response_model=RemediationRecord)
async def get_remediation_by_id(
    remediation_id: UUID,
    settings: Settings = Depends(get_settings),
    executor: RemediationExecutor = Depends(get_remediation_executor),
) -> RemediationRecord:
    """Explicit route returning a single remediation attempt record."""
    try:
        return await anyio.to_thread.run_sync(
            executor.get_remediation, settings, remediation_id
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RemediationPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get(
    "/{lookup_id}",
    response_model=RemediationRecord | RemediationHistoryResponse,
)
async def get_remediation_or_incident_history(
    lookup_id: UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    executor: RemediationExecutor = Depends(get_remediation_executor),
) -> RemediationRecord | RemediationHistoryResponse:
    """Resolve either GET /remediation/{remediation_id} or GET /remediation/{incident_id} cleanly."""
    try:
        try:
            return await anyio.to_thread.run_sync(
                executor.get_remediation, settings, lookup_id
            )
        except LookupError:
            pass
        return await anyio.to_thread.run_sync(
            lambda: executor.list_incident_remediations(
                settings, lookup_id, limit=limit, offset=offset
            )
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(
            status_code=404,
            detail=f"Remediation or incident {lookup_id} not found",
        ) from exc
    except RemediationPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
