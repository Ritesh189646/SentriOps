"""Health check API endpoint."""

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from app.config import Settings, get_settings
from app.services.health_service import evaluate_health

router = APIRouter(tags=["health"])


def get_optional_settings(request: Request) -> Settings | None:
    """Load Settings if configured (respecting test dependency_overrides), or None."""
    override = request.app.dependency_overrides.get(get_settings)
    if override is not None:
        return override()
    try:
        return get_settings()
    except ValidationError:
        return None


@router.get("/health")
def health_check(settings: Settings | None = Depends(get_optional_settings)) -> JSONResponse:
    """Report application and PostgreSQL health status."""
    if settings is None:
        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "application": "sentriops",
                "database": "unconfigured",
                "detail": (
                    "Database environment variables (DATABASE_URL or POSTGRES_*) "
                    "are not configured."
                ),
            },
        )
    status_code, report = evaluate_health(settings)
    return JSONResponse(
        status_code=status_code,
        content=report.model_dump(exclude_none=True),
    )
