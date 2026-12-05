"""API endpoints for manual monitoring execution and status inspection."""

import anyio
from fastapi import APIRouter, Depends, HTTPException

from app.config import Settings, get_settings
from app.models.incident import MonitoringCycleSummary, MonitoringStatusResponse
from app.services.monitoring_service import (
    MonitoringOverlapError,
    MonitoringService,
    get_monitoring_service,
)

router = APIRouter(prefix="/monitoring", tags=["monitoring"])


@router.post("/run", response_model=MonitoringCycleSummary)
async def trigger_monitoring_run(
    settings: Settings = Depends(get_settings),
    monitoring_service: MonitoringService = Depends(get_monitoring_service),
) -> MonitoringCycleSummary:
    """Manually execute one monitoring cycle without blocking the event loop."""
    try:
        return await anyio.to_thread.run_sync(monitoring_service.run_cycle, settings)
    except MonitoringOverlapError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/status", response_model=MonitoringStatusResponse)
def get_monitoring_status(
    settings: Settings = Depends(get_settings),
    monitoring_service: MonitoringService = Depends(get_monitoring_service),
) -> MonitoringStatusResponse:
    """Return current monitoring configuration, state, and last cycle timestamp."""
    return monitoring_service.get_status(settings)
