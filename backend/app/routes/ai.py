"""API routes for Phase 3 SIE evidence indexing, limited Gemini analysis, and AI status."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException

from app.config import Settings, get_settings
from app.models.ai import AIStatusResponse, IncidentAnalysisOutput, IndexIncidentResponse
from app.services.analysis_service import IncidentAnalysisService, get_analysis_service
from app.services.evidence_indexing_service import (
    EvidenceIndexingService,
    IncidentNotFoundError,
    get_evidence_indexing_service,
)
from app.services.gemini_service import (
    GeminiInvalidResponseError,
    GeminiMissingAPIKeyError,
    GeminiService,
    GeminiUnavailableError,
    get_gemini_service,
)
from app.services.sie_service import SIEService, get_sie_service

router = APIRouter(prefix="/ai", tags=["ai"])


@router.get("/status", response_model=AIStatusResponse)
async def get_ai_status(
    settings: Settings = Depends(get_settings),
    sie_service: SIEService = Depends(get_sie_service),
    gemini_service: GeminiService = Depends(get_gemini_service),
) -> AIStatusResponse:
    """Report non-secret configuration and reachability status for SIE and Gemini."""
    sie_summary = await anyio.to_thread.run_sync(sie_service.check_status, settings)
    gemini_summary = gemini_service.check_status(settings)
    return AIStatusResponse(sie=sie_summary, gemini=gemini_summary)


@router.post("/index-incident/{incident_id}", response_model=IndexIncidentResponse)
async def index_incident_evidence(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    indexing_service: EvidenceIndexingService = Depends(get_evidence_indexing_service),
) -> IndexIncidentResponse:
    """Prepare and index Phase 2 evidence for an incident via SIE."""
    try:
        result = await anyio.to_thread.run_sync(
            indexing_service.index_incident_evidence, settings, incident_id
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if result.total_evidence > 0 and result.failed_count == result.total_evidence:
        raise HTTPException(
            status_code=503,
            detail=(
                f"SIE indexing failed for all {result.failed_count} evidence item(s) "
                f"(sie_status={result.sie_status})"
            ),
        )
    return result


@router.post("/analyze-incident/{incident_id}", response_model=IncidentAnalysisOutput)
async def analyze_incident(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    analysis_service: IncidentAnalysisService = Depends(get_analysis_service),
) -> IncidentAnalysisOutput:
    """Retrieve relevant evidence and produce a limited, evidence-grounded analysis."""
    try:
        return await anyio.to_thread.run_sync(
            analysis_service.analyze_incident, settings, incident_id
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (GeminiMissingAPIKeyError, GeminiUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"{exc.error_category}: {exc}",
        ) from exc
    except GeminiInvalidResponseError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"{exc.error_category}: {exc}",
        ) from exc
