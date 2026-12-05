"""Health check API endpoint."""

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app.config import Settings, get_settings
from app.services.health_service import evaluate_health

router = APIRouter(tags=["health"])


@router.get("/health")
def health_check(settings: Settings = Depends(get_settings)) -> JSONResponse:
    """Report application and PostgreSQL health status."""
    status_code, report = evaluate_health(settings)
    return JSONResponse(
        status_code=status_code,
        content=report.model_dump(exclude_none=True),
    )
