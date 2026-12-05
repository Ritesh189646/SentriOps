"""API endpoints for human approval workflow (Phase 6)."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, Header, HTTPException, Query

from app.config import Settings, get_settings
from app.models.safety import (
    ApprovalListResponse,
    ApprovalRecord,
    ApprovalStatus,
    ApproveActionRequest,
    RejectActionRequest,
)
from app.repositories.approval_repository import ApprovalPersistenceError
from app.services.approval_service import (
    ApprovalConflictError,
    ApprovalForbiddenError,
    ApprovalNotFoundError,
    ApprovalService,
    ApprovalUnauthorizedError,
    get_approval_service,
)

router = APIRouter(prefix="/approvals", tags=["approvals"])


@router.get("/pending", response_model=ApprovalListResponse)
async def list_pending_approvals(
    incident_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalListResponse:
    """List pending approval requests awaiting human review."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: approval_service.list_approvals(
                settings,
                status="pending",
                incident_id=incident_id,
                limit=limit,
                offset=offset,
            )
        )
    except ApprovalPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("", response_model=ApprovalListResponse)
async def list_all_approvals(
    status: ApprovalStatus | None = Query(default=None),
    incident_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalListResponse:
    """List approval requests with optional status and incident filters."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: approval_service.list_approvals(
                settings,
                status=status,
                incident_id=incident_id,
                limit=limit,
                offset=offset,
            )
        )
    except ApprovalPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/{approval_id}", response_model=ApprovalRecord)
async def get_approval_detail(
    approval_id: UUID,
    settings: Settings = Depends(get_settings),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Retrieve a single approval request by ID."""
    try:
        return await anyio.to_thread.run_sync(
            approval_service.get_approval, settings, approval_id
        )
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/{approval_id}/approve", response_model=ApprovalRecord)
async def approve_pending_action(
    approval_id: UUID,
    body: ApproveActionRequest | None = None,
    x_approval_token: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Approve a pending action and execute it through the gated MCP executor."""
    req = body or ApproveActionRequest()
    try:
        return await approval_service.approve_and_execute(
            settings,
            approval_id=approval_id,
            approver_id=req.approver_id,
            provided_token=x_approval_token,
        )
    except ApprovalUnauthorizedError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalForbiddenError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ApprovalPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/{approval_id}/reject", response_model=ApprovalRecord)
async def reject_pending_action(
    approval_id: UUID,
    body: RejectActionRequest,
    x_approval_token: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
    approval_service: ApprovalService = Depends(get_approval_service),
) -> ApprovalRecord:
    """Reject a pending action without executing it."""
    try:
        return await approval_service.reject_approval(
            settings,
            approval_id=approval_id,
            approver_id=body.approver_id,
            reason=body.reason,
            provided_token=x_approval_token,
        )
    except ApprovalUnauthorizedError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ApprovalNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ApprovalConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ApprovalPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
