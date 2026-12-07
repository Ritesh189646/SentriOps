"""FastAPI application entrypoint for SentriOps."""

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import Settings, get_settings
from app.logging_config import configure_logging, get_logger
from app.metrics import get_request_metrics
from app.migrations import apply_migrations
from app.routes.ai import router as ai_router
from app.routes.approvals import router as approvals_router
from app.routes.audit import router as audit_router
from app.routes.diagnosis import router as diagnosis_router
from app.routes.health import router as health_router
from app.routes.incidents import router as incidents_router
from app.routes.monitoring import router as monitoring_router
from app.routes.remediation import router as remediation_router
from app.routes.service_testing import router as service_testing_router
from app.routes.tools import router as tools_router
from app.services.monitoring_service import get_monitoring_service


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Initialize logging, apply DB migrations, and manage monitoring lifecycle."""
    settings = get_settings()
    configure_logging(
        log_level=settings.log_level,
        log_file=settings.log_file,
        service_name="api",
        secrets=settings.get_all_secrets(),
    )
    logger = get_logger("main")
    logger.info(
        "Starting %s (env=%s version=%s db_target=%s)",
        settings.app_name,
        settings.app_env,
        settings.app_version,
        settings.get_safe_db_target(),
    )

    try:
        applied = apply_migrations(settings)
        if applied:
            logger.info("Applied database migrations on startup: %s", ", ".join(applied))
    except Exception as exc:
        logger.warning(
            "Startup database migration check skipped (%s); will retry when DB is available",
            type(exc).__name__,
        )

    monitoring_service = get_monitoring_service()
    if settings.monitoring_enabled:
        monitoring_service.start_background_loop(get_settings)

    try:
        yield
    finally:
        await monitoring_service.stop_background_loop()
        logger.info("Shutting down %s", settings.app_name)


app = FastAPI(
    title="SentriOps API",
    description="SentriOps Autonomous Incident Detection, Diagnosis, Safety, Remediation & Observability API",
    version="0.8.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_settings().cors_allowed_origins,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(health_router)
app.include_router(incidents_router)
app.include_router(monitoring_router)
app.include_router(ai_router)
app.include_router(diagnosis_router)
app.include_router(tools_router)
app.include_router(approvals_router)
app.include_router(audit_router)
app.include_router(remediation_router)
app.include_router(service_testing_router)


@app.middleware("http")
async def record_http_5xx_metrics(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Record HTTP 5xx responses for monitoring without blocking requests."""
    response = await call_next(request)
    if response.status_code >= 500:
        get_request_metrics().record_response(
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
        )
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    """Log unexpected server errors safely without leaking internal secrets."""
    logger = get_logger("main")
    logger.error(
        "Unhandled exception on %s %s (%s)",
        request.method,
        request.url.path,
        type(exc).__name__,
    )
    get_request_metrics().record_response(
        method=request.method,
        path=request.url.path,
        status_code=500,
    )
    return JSONResponse(
        status_code=500,
        content={
            "status": "error",
            "detail": "Internal server error",
        },
    )


@app.get("/", tags=["root"])
def read_root(settings: Settings = Depends(get_settings)) -> dict[str, str]:
    """Root endpoint providing basic service metadata."""
    return {
        "application": settings.app_name,
        "version": settings.app_version,
        "environment": settings.app_env,
        "status": "running",
        "health_endpoint": "/health",
    }
