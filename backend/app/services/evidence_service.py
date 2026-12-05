"""Evidence collection service for SentriOps Phase 2 (facts only, no fabrication)."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from app.config import Settings
from app.database import DatabaseStatus
from app.logging_config import (
    InMemoryLogRingBuffer,
    get_log_ring_buffer,
    get_logger,
    sanitize_structure,
    sanitize_text,
)
from app.metrics import RequestMetricsTracker, get_request_metrics
from app.models.incident import EvidenceRecord, IncidentSeverity
from app.services.health_service import HealthReport

logger = get_logger("evidence_service")
_UNSET = object()


def _collect_recent_logs(
    settings: Settings,
    log_buffer: InMemoryLogRingBuffer,
    secrets: tuple[str, ...],
) -> dict[str, Any]:
    """Collect recent sanitized log lines from log file and/or memory buffer."""
    max_lines = settings.evidence_log_lines

    if settings.log_file:
        log_path = Path(settings.log_file)
        if log_path.exists():
            try:
                raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
                tail = [sanitize_text(line, secrets=secrets) for line in raw_lines[-max_lines:]]
                return {
                    "available": True,
                    "log_source": str(log_path),
                    "line_count": len(tail),
                    "recent_logs": tail,
                }
            except OSError as exc:
                return {
                    "available": False,
                    "log_source": str(log_path),
                    "reason": f"Log file could not be read ({type(exc).__name__})",
                }

        # Configured file does not exist; check if in-memory buffer has captured logs.
        buffered = log_buffer.recent_entries(limit=max_lines)
        if buffered:
            return {
                "available": True,
                "log_source": "in_memory_ring_buffer",
                "note": f"Configured log file {log_path} not present; collected from memory buffer",
                "line_count": len(buffered),
                "recent_logs": [
                    sanitize_text(entry.formatted, secrets=secrets) for entry in buffered
                ],
            }

        return {
            "available": False,
            "log_source": str(log_path),
            "reason": f"Log source unavailable: file '{log_path}' does not exist and buffer is empty",
        }

    buffered = log_buffer.recent_entries(limit=max_lines)
    if buffered:
        return {
            "available": True,
            "log_source": "in_memory_ring_buffer",
            "line_count": len(buffered),
            "recent_logs": [
                sanitize_text(entry.formatted, secrets=secrets) for entry in buffered
            ],
        }

    return {
        "available": False,
        "log_source": "in_memory_ring_buffer",
        "reason": "No log file configured and in-memory log buffer is currently empty",
    }


def collect_incident_evidence(
    settings: Settings,
    *,
    incident_id: UUID,
    incident_type: str,
    severity: IncidentSeverity,
    detection_rule: str,
    detected_at: datetime,
    error_messages: list[str],
    db_status: DatabaseStatus | None,
    health_report: HealthReport | None,
    health_error: str | None = None,
    log_buffer: InMemoryLogRingBuffer | None | object = _UNSET,
    metrics: RequestMetricsTracker | None | object = _UNSET,
) -> list[EvidenceRecord]:
    """Collect factual, sanitized evidence items from available system sources."""
    collected_at = datetime.now(timezone.utc)
    secrets = (settings.postgres_password.get_secret_value(),)
    active_log_buffer = (
        get_log_ring_buffer() if log_buffer is _UNSET else log_buffer
    )
    active_metrics = get_request_metrics() if metrics is _UNSET else metrics

    items: list[EvidenceRecord] = []

    # 1. Detection summary evidence
    summary_content = sanitize_structure(
        {
            "detected_at": detected_at.isoformat(),
            "evidence_collected_at": collected_at.isoformat(),
            "incident_type": incident_type,
            "severity": severity,
            "detection_rule": detection_rule,
            "error_messages": error_messages,
            "database_target": settings.get_safe_db_target(),
        },
        secrets=secrets,
    )
    items.append(
        EvidenceRecord(
            id=uuid4(),
            incident_id=incident_id,
            evidence_type="detection_summary",
            source="incident_detector",
            content=summary_content,
            collected_at=collected_at,
        )
    )

    # 2. Application health and PostgreSQL connectivity snapshot
    if health_report is not None and db_status is not None:
        health_content = sanitize_structure(
            {
                "available": True,
                "application_health_status": health_report.status,
                "database_connectivity_status": db_status.status,
                "detail": health_report.detail or db_status.error,
                "checked_at": collected_at.isoformat(),
            },
            secrets=secrets,
        )
    else:
        health_content = sanitize_structure(
            {
                "available": False,
                "reason": health_error or "Health/database status could not be collected",
                "checked_at": collected_at.isoformat(),
            },
            secrets=secrets,
        )
    items.append(
        EvidenceRecord(
            id=uuid4(),
            incident_id=incident_id,
            evidence_type="health_snapshot",
            source="health_service",
            content=health_content,
            collected_at=collected_at,
        )
    )

    # 3. Recent application logs
    try:
        if active_log_buffer is None and not settings.log_file:
            log_content = {
                "available": False,
                "log_source": "none",
                "reason": "No log file or log ring buffer available",
            }
        else:
            fallback_buf = (
                active_log_buffer
                if isinstance(active_log_buffer, InMemoryLogRingBuffer)
                else InMemoryLogRingBuffer(maxlen=1)
            )
            log_content = _collect_recent_logs(settings, fallback_buf, secrets=secrets)
    except Exception as exc:
        log_content = {
            "available": False,
            "log_source": settings.log_file or "in_memory_ring_buffer",
            "reason": f"Log collection failed ({type(exc).__name__})",
        }
    items.append(
        EvidenceRecord(
            id=uuid4(),
            incident_id=incident_id,
            evidence_type="application_logs",
            source="log_collector",
            content=sanitize_structure(log_content, secrets=secrets),
            collected_at=collected_at,
        )
    )

    # 4. HTTP 5xx request metrics
    if active_metrics is not None:
        recent_5xx = active_metrics.recent_5xx(
            window_seconds=settings.http_5xx_window_seconds,
            now=collected_at,
        )
        metrics_content = sanitize_structure(
            {
                "available": True,
                "window_seconds": settings.http_5xx_window_seconds,
                "http_5xx_count": len(recent_5xx),
                "threshold": settings.http_5xx_threshold,
                "recent_events": [
                    {
                        "timestamp": ev.timestamp.isoformat(),
                        "method": ev.method,
                        "path": ev.path,
                        "status_code": ev.status_code,
                    }
                    for ev in recent_5xx[-20:]
                ],
            },
            secrets=secrets,
        )
    else:
        metrics_content = {
            "available": False,
            "reason": "Request metrics source unavailable",
        }
    items.append(
        EvidenceRecord(
            id=uuid4(),
            incident_id=incident_id,
            evidence_type="http_5xx_metrics",
            source="request_metrics",
            content=metrics_content,
            collected_at=collected_at,
        )
    )

    return items


def collect_recovery_evidence(
    settings: Settings,
    *,
    incident_id: UUID,
    detection_rule: str,
    resolved_at: datetime,
    db_status: DatabaseStatus,
    health_report: HealthReport,
) -> EvidenceRecord:
    """Create a factual recovery evidence record when an incident resolves."""
    secrets = (settings.postgres_password.get_secret_value(),)
    content = sanitize_structure(
        {
            "resolved_at": resolved_at.isoformat(),
            "detection_rule": detection_rule,
            "application_health_status": health_report.status,
            "database_connectivity_status": db_status.status,
            "database_target": settings.get_safe_db_target(),
        },
        secrets=secrets,
    )
    return EvidenceRecord(
        id=uuid4(),
        incident_id=incident_id,
        evidence_type="recovery_verification",
        source="monitoring_service",
        content=content,
        collected_at=resolved_at,
    )
