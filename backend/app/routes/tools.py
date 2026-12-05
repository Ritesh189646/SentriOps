"""API routes for Phase 5 MCP tool listing and controlled investigations."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query

from app.config import Settings, get_settings
from app.mcp.registry import ToolRegistry, get_tool_registry
from app.models.mcp import (
    InvestigationRecord,
    ToolExecutionHistoryResponse,
    ToolListResponse,
)
from app.repositories.diagnosis_repository import DiagnosisPersistenceError
from app.repositories.investigation_repository import InvestigationPersistenceError
from app.services.evidence_indexing_service import IncidentNotFoundError
from app.services.gemini_service import (
    GeminiInvalidResponseError,
    GeminiMissingAPIKeyError,
    GeminiUnavailableError,
)
from app.services.investigation_service import (
    InvestigationService,
    NoDiagnosisAvailableError,
    get_investigation_service,
)

router = APIRouter(tags=["mcp-investigation"])


@router.get("/tools", response_model=ToolListResponse)
def list_registered_tools(
    registry: ToolRegistry = Depends(get_tool_registry),
) -> ToolListResponse:
    """List allowlisted MCP engineering tools and their non-secret metadata."""
    tools = registry.list_definitions()
    return ToolListResponse(tools=tools, count=len(tools))


@router.post("/investigation/{incident_id}/run", response_model=InvestigationRecord)
async def run_controlled_investigation(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> InvestigationRecord:
    """Start a bounded, read-only-safe MCP tool investigation for a diagnosed incident."""
    try:
        return await investigation_service.run_investigation(settings, incident_id)
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except NoDiagnosisAvailableError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (GeminiMissingAPIKeyError, GeminiUnavailableError) as exc:
        raise HTTPException(status_code=503, detail=f"{exc.error_category}: {exc}") from exc
    except GeminiInvalidResponseError as exc:
        raise HTTPException(status_code=502, detail=f"{exc.error_category}: {exc}") from exc
    except (InvestigationPersistenceError, DiagnosisPersistenceError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/investigation/{incident_id}", response_model=InvestigationRecord)
async def get_latest_investigation_summary(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> InvestigationRecord:
    """Retrieve the latest completed or approval_required investigation for an incident."""
    try:
        return await anyio.to_thread.run_sync(
            investigation_service.get_latest_investigation, settings, incident_id
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvestigationPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/investigation/{incident_id}/executions", response_model=ToolExecutionHistoryResponse)
async def get_investigation_tool_executions(
    incident_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    investigation_service: InvestigationService = Depends(get_investigation_service),
) -> ToolExecutionHistoryResponse:
    """Retrieve persisted MCP tool execution history for an incident."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: investigation_service.get_execution_history(
                settings, incident_id, limit=limit, offset=offset
            )
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvestigationPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
