"""API endpoints for inspecting and verifying the hash-linked audit ledger."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query

from app.config import Settings, get_settings
from app.models.safety import AuditListResponse, AuditVerificationResult
from app.services.audit_service import AuditService, get_audit_service

router = APIRouter(prefix="/audit", tags=["audit"])


@router.get("", response_model=AuditListResponse)
async def list_audit_events(
    incident_id: UUID | None = Query(default=None),
    event_type: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditListResponse:
    """List sanitized audit ledger events ordered newest first."""
    try:
        items = await anyio.to_thread.run_sync(
            lambda: audit_service.list_events(
                settings,
                incident_id=incident_id,
                event_type=event_type,
                limit=limit,
                offset=offset,
            )
        )
        return AuditListResponse(items=items, count=len(items))
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Could not query audit ledger ({type(exc).__name__})",
        ) from exc


@router.get("/verify", response_model=AuditVerificationResult)
async def verify_audit_chain(
    settings: Settings = Depends(get_settings),
    audit_service: AuditService = Depends(get_audit_service),
) -> AuditVerificationResult:
    """Verify hash-chain integrity across all persisted audit_ledger records."""
    try:
        return await anyio.to_thread.run_sync(audit_service.verify_chain, settings)
    except Exception as exc:
        raise HTTPException(
            status_code=503,
            detail=f"Could not verify audit ledger ({type(exc).__name__})",
        ) from exc
