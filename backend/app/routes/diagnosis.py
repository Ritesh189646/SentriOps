"""API routes for Phase 4 evidence-grounded incident diagnosis."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, HTTPException, Query

from app.config import Settings, get_settings
from app.models.diagnosis import DiagnosisHistoryResponse, DiagnosisRecord
from app.repositories.diagnosis_repository import DiagnosisPersistenceError
from app.services.diagnosis_service import (
    DiagnosisService,
    NoEvidenceAvailableError,
    get_diagnosis_service,
)
from app.services.evidence_indexing_service import IncidentNotFoundError
from app.services.gemini_service import (
    GeminiInvalidResponseError,
    GeminiMissingAPIKeyError,
    GeminiUnavailableError,
)
from app.services.sie_service import SIEError

router = APIRouter(prefix="/diagnosis", tags=["diagnosis"])


@router.post("/{incident_id}", response_model=DiagnosisRecord)
async def create_incident_diagnosis(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    diagnosis_service: DiagnosisService = Depends(get_diagnosis_service),
) -> DiagnosisRecord:
    """Generate, validate, persist, and return an evidence-grounded diagnosis."""
    try:
        return await anyio.to_thread.run_sync(
            diagnosis_service.diagnose_incident, settings, incident_id
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except NoEvidenceAvailableError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except (GeminiMissingAPIKeyError, GeminiUnavailableError) as exc:
        raise HTTPException(
            status_code=503,
            detail=f"{exc.error_category}: {exc}",
        ) from exc
    except SIEError as exc:
        raise HTTPException(
            status_code=503,
            detail=f"sie_unavailable: {exc}",
        ) from exc
    except GeminiInvalidResponseError as exc:
        raise HTTPException(
            status_code=502,
            detail=f"{exc.error_category}: {exc}",
        ) from exc
    except DiagnosisPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/{incident_id}", response_model=DiagnosisRecord)
async def get_latest_incident_diagnosis(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    diagnosis_service: DiagnosisService = Depends(get_diagnosis_service),
) -> DiagnosisRecord:
    """Retrieve the latest validated diagnosis for an incident."""
    try:
        return await anyio.to_thread.run_sync(
            diagnosis_service.get_latest_diagnosis, settings, incident_id
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DiagnosisPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.get("/{incident_id}/history", response_model=DiagnosisHistoryResponse)
async def get_incident_diagnosis_history(
    incident_id: UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    diagnosis_service: DiagnosisService = Depends(get_diagnosis_service),
) -> DiagnosisHistoryResponse:
    """Retrieve preserved diagnosis history for an incident ordered newest first."""
    try:
        return await anyio.to_thread.run_sync(
            lambda: diagnosis_service.get_diagnosis_history(
                settings, incident_id, limit=limit, offset=offset
            )
        )
    except IncidentNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except DiagnosisPersistenceError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
