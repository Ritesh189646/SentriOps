"""API endpoints for authorized Service Testing registration, safe execution, and history."""

from __future__ import annotations

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, Header, HTTPException, Query

from app.config import Settings, get_settings
from app.models.service_testing import (
    RegisterServiceRequest,
    RevokeServiceRequest,
    RunServiceTestRequest,
    ServiceTargetListResponse,
    ServiceTargetRecord,
    ServiceTestRunListResponse,
    ServiceTestRunRecord,
)
from app.repositories.approval_repository import ApprovalPersistenceError
from app.repositories.service_testing_repository import ServiceTestingPersistenceError
from app.services.approval_service import ApprovalUnauthorizedError
from app.services.service_testing_service import (
    ServiceAuthorizationError,
    ServiceNotFoundError,
    ServiceTargetValidationError,
    ServiceTestingService,
    get_service_testing_service,
)

router = APIRouter(prefix="/service-testing", tags=["service-testing"])


@router.post("/services", response_model=ServiceTargetRecord)
async def register_service_target(
    body: RegisterServiceRequest,
    x_approval_token: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTargetRecord:
    """Register a website/API endpoint for authorized safe synthetic checks."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: service.register_service(
                settings, body, provided_token=x_approval_token
            )
        )
    except ApprovalUnauthorizedError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ServiceAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ServiceTargetValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (ServiceTestingPersistenceError, ApprovalPersistenceError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/services", response_model=ServiceTargetListResponse)
async def list_registered_services(
    limit: int = Query(default=100, ge=1, le=200),
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTargetListResponse:
    """List registered Service Testing targets ordered newest first."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: service.list_services(settings, limit=limit)
        )
    except ServiceTestingPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/services/{service_id}", response_model=ServiceTargetRecord)
async def get_registered_service(
    service_id: UUID,
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTargetRecord:
    """Retrieve a single registered Service Testing target."""
    try:
        return await anyio.to_thread.run_sync(
            service.get_service, settings, service_id
        )
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ServiceTestingPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/services/{service_id}/revoke", response_model=ServiceTargetRecord)
async def revoke_service_authorization(
    service_id: UUID,
    body: RevokeServiceRequest | None = None,
    x_approval_token: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTargetRecord:
    """Revoke testing authorization for a registered service."""
    req = body or RevokeServiceRequest()
    try:
        return await anyio.to_thread.run_sync(
            lambda: service.revoke_service(
                settings,
                service_id,
                revoked_by=req.revoked_by,
                reason=req.reason,
                provided_token=x_approval_token,
            )
        )
    except ApprovalUnauthorizedError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ServiceTestingPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/services/{service_id}/run", response_model=ServiceTestRunRecord)
async def run_service_test(
    service_id: UUID,
    body: RunServiceTestRequest | None = None,
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTestRunRecord:
    """Execute safe HTTP/latency/SSL checks for an explicitly authorized service."""
    req = body or RunServiceTestRequest()
    try:
        return await anyio.to_thread.run_sync(
            lambda: service.run_service_checks(
                settings, service_id, triggered_by=req.triggered_by
            )
        )
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ServiceAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ServiceTargetValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ServiceTestingPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/services/{service_id}/runs", response_model=ServiceTestRunListResponse)
async def list_service_runs(
    service_id: UUID,
    limit: int = Query(default=50, ge=1, le=200),
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTestRunListResponse:
    """Retrieve safe test execution history for a specific registered service."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: service.list_test_runs(settings, service_id=service_id, limit=limit)
        )
    except ServiceNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ServiceTestingPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/runs", response_model=ServiceTestRunListResponse)
async def list_all_service_runs(
    limit: int = Query(default=50, ge=1, le=200),
    settings: Settings = Depends(get_settings),
    service: ServiceTestingService = Depends(get_service_testing_service),
) -> ServiceTestRunListResponse:
    """Retrieve recent safe test executions across all registered services."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: service.list_test_runs(settings, service_id=None, limit=limit)
        )
    except ServiceTestingPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
