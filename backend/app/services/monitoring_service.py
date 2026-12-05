"""Controlled monitoring and deterministic incident detection service."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import anyio

from app.config import Settings
from app.database import DatabaseStatus, check_database_connection
from app.logging_config import InMemoryLogRingBuffer, get_log_ring_buffer, get_logger, sanitize_text
from app.metrics import RequestMetricsTracker, get_request_metrics
from app.models.incident import (
    IncidentSeverity,
    MonitoringCycleSummary,
    MonitoringStatusResponse,
)
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.services.audit_service import get_audit_service
from app.services.evidence_service import collect_incident_evidence, collect_recovery_evidence
from app.services.health_service import HealthReport, evaluate_health

logger = get_logger("monitoring")


class MonitoringOverlapError(RuntimeError):
    """Raised when a monitoring cycle is requested while another cycle is active."""


@dataclass(frozen=True)
class _DetectionRuleSpec:
    fingerprint: str
    incident_type: str
    title: str
    description: str
    severity: IncidentSeverity
    source: str
    detection_rule: str
    active: bool
    error_messages: list[str]


class MonitoringService:
    """Executes non-overlapping read-only monitoring cycles and manages incidents."""

    def __init__(
        self,
        *,
        repository: IncidentRepository | None = None,
        log_buffer: InMemoryLogRingBuffer | None = None,
        metrics: RequestMetricsTracker | None = None,
        db_checker: Callable[[Settings], DatabaseStatus] = check_database_connection,
        health_evaluator: Callable[[Settings], tuple[int, HealthReport]] = evaluate_health,
    ) -> None:
        self._repository = repository if repository is not None else get_incident_repository()
        self._log_buffer = log_buffer if log_buffer is not None else get_log_ring_buffer()
        self._metrics = metrics if metrics is not None else get_request_metrics()
        self._db_checker = db_checker
        self._health_evaluator = health_evaluator

        self._cycle_lock = threading.Lock()
        self._status_lock = threading.Lock()
        self._running = False
        self._total_cycles = 0
        self._last_run_at: datetime | None = None
        self._last_run_status: str | None = None
        self._last_run_summary: MonitoringCycleSummary | None = None

        self._bg_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None

    def _recent_app_error_logs(self, settings: Settings, now: datetime) -> list[str]:
        """Return recent sanitized application ERROR/CRITICAL logs within configured window."""
        cutoff = now - timedelta(seconds=settings.error_log_window_seconds)
        entries = self._log_buffer.recent_entries(limit=500)
        secrets = (settings.postgres_password.get_secret_value(),)

        error_lines: list[str] = []
        for entry in entries:
            if entry.timestamp < cutoff:
                continue
            if entry.level not in ("ERROR", "CRITICAL"):
                continue
            # Ignore monitoring/evidence internal logs to prevent self-triggering loops.
            if entry.logger_name.startswith(
                ("sentri_ops.monitoring", "sentri_ops.evidence_service")
            ):
                continue
            error_lines.append(sanitize_text(entry.formatted, secrets=secrets))
        return error_lines

    def run_cycle(self, settings: Settings) -> MonitoringCycleSummary:
        """Execute one deterministic monitoring cycle without overlapping concurrent runs."""
        if not self._cycle_lock.acquire(blocking=False):
            raise MonitoringOverlapError("A monitoring cycle is already running")

        cycle_id = uuid4()
        started_at = datetime.now(timezone.utc)
        secrets = (settings.postgres_password.get_secret_value(),)

        with self._status_lock:
            self._running = True

        logger.info("Starting monitoring cycle %s", cycle_id, extra={"service": "monitor"})

        errors: list[str] = []
        created_count = 0
        updated_count = 0
        resolved_count = 0
        evidence_count = 0

        db_status: DatabaseStatus | None = None
        health_status_code: int | None = None
        health_report: HealthReport | None = None
        health_error: str | None = None

        try:
            # Flush any buffered outage incidents first if PostgreSQL recovered between cycles.
            self._repository.flush_buffer_to_postgres(settings)

            # Signal 1: PostgreSQL connectivity
            try:
                db_status = self._db_checker(settings)
            except Exception as exc:
                safe_msg = sanitize_text(str(exc), secrets=secrets)
                db_status = DatabaseStatus(
                    connected=False,
                    status="disconnected",
                    error=f"Database check exception ({type(exc).__name__}): {safe_msg}",
                )
                errors.append(db_status.error)

            # Signal 2: Application health evaluation
            try:
                health_status_code, health_report = self._health_evaluator(settings)
            except Exception as exc:
                health_error = f"Health check exception ({type(exc).__name__})"
                errors.append(health_error)
                health_status_code = 500
                health_report = HealthReport(
                    status="unhealthy",
                    application=settings.app_name,
                    database=db_status.status if db_status else "unknown",
                    detail=health_error,
                )

            # Signal 3: Application error logs in window
            error_log_lines = self._recent_app_error_logs(settings, started_at)
            error_log_count = len(error_log_lines)

            # Signal 4: HTTP 5xx responses in window
            recent_5xx = self._metrics.recent_5xx(
                window_seconds=settings.http_5xx_window_seconds,
                now=started_at,
            )
            http_5xx_count = len(recent_5xx)

            rules = [
                _DetectionRuleSpec(
                    fingerprint="postgres:connectivity_unavailable",
                    incident_type="postgres_unavailable",
                    title="PostgreSQL database is unavailable",
                    description=(
                        f"PostgreSQL connectivity check failed for {settings.get_safe_db_target()}."
                    ),
                    severity="critical",
                    source="database_probe",
                    detection_rule="postgres_connectivity == disconnected",
                    active=not db_status.connected,
                    error_messages=[db_status.error or "Database connection failed"],
                ),
                _DetectionRuleSpec(
                    fingerprint="app:health_unhealthy",
                    incident_type="application_unhealthy",
                    title="Application health check reported unhealthy",
                    description="GET /health evaluation returned a non-healthy status while database was connected.",
                    severity="high",
                    source="health_service",
                    detection_rule="app_health != healthy (with database connected)",
                    active=db_status.connected
                    and (health_status_code >= 500 or health_report.status != "healthy"),
                    error_messages=[
                        health_report.detail or f"Health status={health_report.status} (HTTP {health_status_code})"
                    ],
                ),
                _DetectionRuleSpec(
                    fingerprint="app:repeated_error_logs",
                    incident_type="repeated_error_logs",
                    title="Repeated application errors detected in logs",
                    description=(
                        f"Detected {error_log_count} ERROR/CRITICAL log events within "
                        f"{settings.error_log_window_seconds}s (threshold={settings.error_log_threshold})."
                    ),
                    severity="high",
                    source="log_monitor",
                    detection_rule=(
                        f"error_logs_in_{settings.error_log_window_seconds}s >= {settings.error_log_threshold}"
                    ),
                    active=error_log_count >= settings.error_log_threshold,
                    error_messages=error_log_lines[-5:],
                ),
                _DetectionRuleSpec(
                    fingerprint="app:http_5xx_spike",
                    incident_type="http_5xx_spike",
                    title="Elevated HTTP 5xx responses detected",
                    description=(
                        f"Observed {http_5xx_count} HTTP 5xx responses within "
                        f"{settings.http_5xx_window_seconds}s (threshold={settings.http_5xx_threshold})."
                    ),
                    severity="high",
                    source="request_metrics",
                    detection_rule=(
                        f"http_5xx_in_{settings.http_5xx_window_seconds}s >= {settings.http_5xx_threshold}"
                    ),
                    active=http_5xx_count >= settings.http_5xx_threshold,
                    error_messages=[
                        f"{ev.method} {ev.path} -> HTTP {ev.status_code} at {ev.timestamp.isoformat()}"
                        for ev in recent_5xx[-5:]
                    ],
                ),
            ]

            for rule in rules:
                try:
                    if rule.active:
                        incident, created = self._repository.upsert_active_incident(
                            settings,
                            fingerprint=rule.fingerprint,
                            title=rule.title,
                            description=rule.description,
                            severity=rule.severity,
                            source=rule.source,
                            observed_at=started_at,
                        )
                        if created:
                            created_count += 1
                            get_audit_service().record_event(
                                settings,
                                event_type="incident_detected",
                                actor="monitoring_service",
                                action_summary=f"Detected incident '{rule.title}' ({rule.fingerprint})",
                                decision="recorded",
                                incident_id=incident.id,
                                relevant_references={
                                    "fingerprint": rule.fingerprint,
                                    "severity": rule.severity,
                                    "detection_rule": rule.detection_rule,
                                },
                            )
                            evidence = collect_incident_evidence(
                                settings,
                                incident_id=incident.id,
                                incident_type=rule.incident_type,
                                severity=rule.severity,
                                detection_rule=rule.detection_rule,
                                detected_at=started_at,
                                error_messages=rule.error_messages,
                                db_status=db_status,
                                health_report=health_report,
                                health_error=health_error,
                                log_buffer=self._log_buffer,
                                metrics=self._metrics,
                            )
                            evidence_count += self._repository.add_evidence(settings, evidence)
                        else:
                            updated_count += 1
                    else:
                        resolved_inc = self._repository.resolve_open_incident(
                            settings,
                            fingerprint=rule.fingerprint,
                            resolved_at=started_at,
                        )
                        if resolved_inc is not None:
                            resolved_count += 1
                            recovery_ev = collect_recovery_evidence(
                                settings,
                                incident_id=resolved_inc.id,
                                detection_rule=rule.detection_rule,
                                resolved_at=started_at,
                                db_status=db_status,
                                health_report=health_report,
                            )
                            evidence_count += self._repository.add_evidence(settings, [recovery_ev])
                except Exception as exc:
                    err_summary = f"Rule '{rule.fingerprint}' processing failed ({type(exc).__name__})"
                    errors.append(err_summary)
                    logger.error(err_summary, extra={"service": "monitor"})

            completed_at = datetime.now(timezone.utc)
            summary = MonitoringCycleSummary(
                cycle_id=cycle_id,
                started_at=started_at,
                completed_at=completed_at,
                status="completed_with_errors" if errors else "completed",
                signals={
                    "database_connected": db_status.connected if db_status else False,
                    "database_status": db_status.status if db_status else "unknown",
                    "application_health": health_report.status if health_report else "unknown",
                    "health_http_status": health_status_code,
                    "error_logs_in_window": error_log_count,
                    "error_log_threshold": settings.error_log_threshold,
                    "http_5xx_in_window": http_5xx_count,
                    "http_5xx_threshold": settings.http_5xx_threshold,
                },
                incidents_created=created_count,
                incidents_updated=updated_count,
                incidents_resolved=resolved_count,
                evidence_collected=evidence_count,
                errors=errors,
            )

            with self._status_lock:
                self._total_cycles += 1
                self._last_run_at = completed_at
                self._last_run_status = summary.status
                self._last_run_summary = summary

            logger.info(
                "Completed monitoring cycle %s (status=%s created=%d updated=%d resolved=%d evidence=%d)",
                cycle_id,
                summary.status,
                created_count,
                updated_count,
                resolved_count,
                evidence_count,
                extra={"service": "monitor"},
            )
            return summary
        finally:
            with self._status_lock:
                self._running = False
            self._cycle_lock.release()

    def get_status(self, settings: Settings) -> MonitoringStatusResponse:
        """Return current monitoring configuration, state, and last cycle summary."""
        with self._status_lock:
            return MonitoringStatusResponse(
                enabled=settings.monitoring_enabled,
                running=self._running,
                interval_seconds=settings.monitoring_interval_seconds,
                total_cycles=self._total_cycles,
                last_run_at=self._last_run_at,
                last_run_status=self._last_run_status,
                buffered_incidents_count=self._repository.buffered_count(settings),
                last_run_summary=self._last_run_summary,
            )

    async def _background_loop(self, settings_provider: Callable[[], Settings]) -> None:
        """Periodically execute monitoring cycles without blocking the FastAPI event loop."""
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            current_settings = settings_provider()
            try:
                await anyio.to_thread.run_sync(self.run_cycle, current_settings)
            except MonitoringOverlapError:
                logger.info(
                    "Skipped scheduled monitoring cycle because one is already running",
                    extra={"service": "monitor"},
                )
            except Exception as exc:
                logger.error(
                    "Unexpected monitoring loop error (%s)",
                    type(exc).__name__,
                    extra={"service": "monitor"},
                )

            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=current_settings.monitoring_interval_seconds,
                )
            except TimeoutError:
                continue

    def start_background_loop(self, settings_provider: Callable[[], Settings]) -> None:
        """Start the background monitoring asyncio task if not already running."""
        if self._bg_task is not None and not self._bg_task.done():
            return
        self._stop_event = asyncio.Event()
        self._bg_task = asyncio.create_task(self._background_loop(settings_provider))
        logger.info("Background monitoring loop started", extra={"service": "monitor"})

    async def stop_background_loop(self) -> None:
        """Stop the background monitoring asyncio task gracefully."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._bg_task is not None:
            try:
                await self._bg_task
            except asyncio.CancelledError:
                pass
            self._bg_task = None
            logger.info("Background monitoring loop stopped", extra={"service": "monitor"})


_MONITORING_SERVICE = MonitoringService()


def get_monitoring_service() -> MonitoringService:
    """Return the shared MonitoringService singleton."""
    return _MONITORING_SERVICE
