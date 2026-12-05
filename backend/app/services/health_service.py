"""Health evaluation service combining application and database status."""

import json
from pathlib import Path

from pydantic import BaseModel

from app.config import Settings
from app.database import check_database_connection
from app.logging_config import get_logger, sanitize_text

logger = get_logger("health_service")


class HealthReport(BaseModel):
    """Structured health check payload returned by GET /health."""

    status: str
    application: str
    database: str
    detail: str | None = None


def read_dev_fault(settings: Settings) -> dict[str, object] | None:
    """Return active controlled local dev fault state when running in development/test."""
    if settings.app_env not in ("development", "test") or not settings.dev_fault_file:
        return None
    fault_path = Path(settings.dev_fault_file)
    if not fault_path.exists():
        return None
    try:
        raw = json.loads(fault_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) and raw.get("active", True) else None
    except Exception:
        return {
            "active": True,
            "fault_type": "corrupt_dev_fault_state",
            "recoverable_by_restart": True,
            "detail": "Local dev fault marker active",
        }


def evaluate_health(settings: Settings) -> tuple[int, HealthReport]:
    """Evaluate application and database health and return HTTP status + payload."""
    db_status = check_database_connection(settings)
    dev_fault = read_dev_fault(settings)

    if db_status.connected and dev_fault is not None:
        detail = sanitize_text(
            str(dev_fault.get("detail") or "Controlled local API health degradation active"),
            secrets=settings.get_all_secrets(),
        )
        logger.warning(
            "Health check unhealthy due to controlled local dev fault (detail=%s)",
            detail,
        )
        return (
            503,
            HealthReport(
                status="unhealthy",
                application=settings.app_name,
                database=db_status.status,
                detail=detail,
            ),
        )

    if db_status.connected:
        logger.info(
            "Health check passed (database=%s target=%s)",
            db_status.status,
            settings.get_safe_db_target(),
        )
        return (
            200,
            HealthReport(
                status="healthy",
                application=settings.app_name,
                database=db_status.status,
            ),
        )

    logger.warning(
        "Health check degraded/unhealthy (database=%s target=%s detail=%s)",
        db_status.status,
        settings.get_safe_db_target(),
        db_status.error,
    )
    return (
        503,
        HealthReport(
            status="unhealthy",
            application=settings.app_name,
            database=db_status.status,
            detail=db_status.error or "Database connection failed",
        ),
    )
