"""API endpoints for inspecting detected incidents and collected evidence."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query

from app.config import Settings, get_settings
from app.models.incident import (
    IncidentEvidenceListResponse,
    IncidentListResponse,
    IncidentRecord,
    IncidentStatus,
)
from app.repositories.incident_repository import IncidentRepository, get_incident_repository

router = APIRouter(prefix="/incidents", tags=["incidents"])


@router.get("", response_model=IncidentListResponse)
def list_incidents(
    status: IncidentStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    settings: Settings = Depends(get_settings),
    repository: IncidentRepository = Depends(get_incident_repository),
) -> IncidentListResponse:
    """List detected incidents ordered by most recently observed."""
    items, storage_mode = repository.list_incidents(
        settings,
        status=status,
        limit=limit,
        offset=offset,
    )
    return IncidentListResponse(
        items=items,
        count=len(items),
        storage_mode=storage_mode,
    )


@router.get("/{incident_id}", response_model=IncidentRecord)
def get_incident(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    repository: IncidentRepository = Depends(get_incident_repository),
) -> IncidentRecord:
    """Return details for a specific incident."""
    incident = repository.get_incident(settings, incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return incident


@router.get("/{incident_id}/evidence", response_model=IncidentEvidenceListResponse)
def get_incident_evidence(
    incident_id: UUID,
    settings: Settings = Depends(get_settings),
    repository: IncidentRepository = Depends(get_incident_repository),
) -> IncidentEvidenceListResponse:
    """Return all collected evidence items associated with a specific incident."""
    evidence = repository.list_evidence(settings, incident_id)
    if evidence is None:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")
    return IncidentEvidenceListResponse(
        incident_id=incident_id,
        items=evidence,
        count=len(evidence),
    )
