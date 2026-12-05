"""Independent recovery verification service for Phase 7 remediations."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

from app.config import Settings
from app.database import DatabaseStatus, check_database_connection
from app.logging_config import (
    InMemoryLogRingBuffer,
    get_log_ring_buffer,
    get_logger,
    sanitize_structure,
    sanitize_text,
)
from app.mcp.server import run_predefined_diagnostic
from app.metrics import RequestMetricsTracker, get_request_metrics
from app.models.incident import EvidenceRecord, IncidentRecord
from app.models.remediation import (
    HealthSnapshot,
    RecoveryStatus,
    RecoveryVerificationResult,
    RemediationRecord,
    RemediationStatus,
    VerificationCheckItem,
)
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.repositories.remediation_repository import (
    RemediationRepository,
    get_remediation_repository,
)
from app.services.audit_service import AuditService, get_audit_service
from app.services.evidence_service import collect_recovery_evidence
from app.services.health_service import HealthReport, evaluate_health
from app.services.remediation_validator import RemediationValidationError

logger = get_logger("recovery_verification")


class RecoveryVerificationService:
    """Independently verifies system health and decides whether an incident truly recovered."""

    def __init__(
        self,
        *,
        incident_repository: IncidentRepository | None = None,
        remediation_repository: RemediationRepository | None = None,
        audit_service: AuditService | None = None,
        db_checker: Callable[[Settings], DatabaseStatus] = check_database_connection,
        health_evaluator: Callable[[Settings], tuple[int, HealthReport]] = evaluate_health,
        diagnostic_runner: Callable[[str], dict[str, Any]] = run_predefined_diagnostic,
        log_buffer: InMemoryLogRingBuffer | None = None,
        metrics: RequestMetricsTracker | None = None,
    ) -> None:
        self._incident_repo = (
            incident_repository if incident_repository is not None else get_incident_repository()
        )
        self._remediation_repo = (
            remediation_repository
            if remediation_repository is not None
            else get_remediation_repository()
        )
        self._audit = audit_service if audit_service is not None else get_audit_service()
        self._db_checker = db_checker
        self._health_evaluator = health_evaluator
        self._diagnostic_runner = diagnostic_runner
        self._log_buffer = log_buffer if log_buffer is not None else get_log_ring_buffer()
        self._metrics = metrics if metrics is not None else get_request_metrics()

    def _recent_app_error_count(self, settings: Settings, now: datetime) -> int:
        cutoff = now - timedelta(seconds=settings.error_log_window_seconds)
        count = 0
        for entry in self._log_buffer.recent_entries(limit=500):
            if entry.timestamp < cutoff:
                continue
            if entry.level not in ("ERROR", "CRITICAL"):
                continue
            if entry.logger_name.startswith(
                (
                    "sentri_ops.monitoring",
                    "sentri_ops.evidence_service",
                    "sentri_ops.recovery_verification",
                )
            ):
                continue
            count += 1
        return count

    def capture_health_snapshot(
        self,
        settings: Settings,
        *,
        now: datetime | None = None,
    ) -> HealthSnapshot:
        """Capture factual pre- or post-action health, DB connectivity, and error signals."""
        ts = now or datetime.now(timezone.utc)
        secrets = settings.get_all_secrets()
        try:
            db_status = self._db_checker(settings)
        except Exception as exc:
            db_status = DatabaseStatus(
                connected=False,
                status="disconnected",
                error=sanitize_text(
                    f"Database probe failed ({type(exc).__name__})", secrets=secrets
                ),
            )

        try:
            http_status, health_report = self._health_evaluator(settings)
        except Exception as exc:
            http_status = 500
            health_report = HealthReport(
                status="unhealthy",
                application=settings.app_name,
                database=db_status.status,
                detail=f"Health evaluator error ({type(exc).__name__})",
            )

        err_logs = self._recent_app_error_count(settings, ts)
        http_5xx = len(
            self._metrics.recent_5xx(window_seconds=settings.http_5xx_window_seconds, now=ts)
        )
        detail = health_report.detail or db_status.error
        return HealthSnapshot(
            captured_at=ts,
            application_status=health_report.status,
            health_http_status=http_status,
            database_connected=db_status.connected,
            database_status=db_status.status,
            error_logs_in_window=err_logs,
            http_5xx_in_window=http_5xx,
            detail=sanitize_text(detail, secrets=secrets) if detail else None,
        )

    @staticmethod
    def _incident_signal_active(
        settings: Settings,
        incident: IncidentRecord,
        snapshot: HealthSnapshot,
    ) -> tuple[bool, str]:
        """Evaluate whether the incident's own detection condition is still active."""
        fp = incident.fingerprint
        if fp == "postgres:connectivity_unavailable":
            active = not snapshot.database_connected
            return active, "PostgreSQL connectivity still disconnected" if active else "PostgreSQL connectivity healthy"
        if fp == "app:health_unhealthy":
            active = snapshot.health_http_status >= 500 or snapshot.application_status != "healthy"
            return active, "Application health check still unhealthy" if active else "Application health check healthy"
        if fp == "app:repeated_error_logs":
            active = snapshot.error_logs_in_window >= settings.error_log_threshold
            return (
                active,
                f"Error logs in window ({snapshot.error_logs_in_window}) >= {settings.error_log_threshold}"
                if active
                else f"Error logs in window ({snapshot.error_logs_in_window}) below threshold",
            )
        if fp == "app:http_5xx_spike":
            active = snapshot.http_5xx_in_window >= settings.http_5xx_threshold
            return (
                active,
                f"HTTP 5xx count ({snapshot.http_5xx_in_window}) >= {settings.http_5xx_threshold}"
                if active
                else f"HTTP 5xx count ({snapshot.http_5xx_in_window}) below threshold",
            )

        active = (
            not snapshot.database_connected
            or snapshot.health_http_status >= 500
            or snapshot.application_status != "healthy"
        )
        return (
            active,
            "Health/DB checks failed for incident"
            if active
            else "Application health and database connectivity healthy",
        )

    def verify_remediation(
        self,
        settings: Settings,
        *,
        remediation_id: UUID,
    ) -> RemediationRecord:
        """Independently verify recovery after remediation and resolve ONLY if confirmed."""
        remediation = self._remediation_repo.get_remediation(settings, remediation_id)
        if remediation is None:
            raise LookupError(f"Remediation {remediation_id} not found")

        incident = self._incident_repo.get_incident(settings, remediation.incident_id)
        if incident is None:
            raise LookupError(f"Incident {remediation.incident_id} not found")

        if remediation.execution_status in ("not_started", "rejected", "skipped"):
            raise RemediationValidationError(
                f"Cannot verify remediation with execution_status='{remediation.execution_status}'",
                error_category="remediation_not_executed",
            )

        verified_at = datetime.now(timezone.utc)
        secrets = settings.get_all_secrets()

        self._audit.record_event(
            settings,
            event_type="recovery_verification_started",
            actor="recovery_verification_service",
            action_summary=f"Starting independent recovery verification for remediation {remediation_id}",
            decision="started",
            incident_id=incident.id,
            relevant_references={
                "remediation_id": str(remediation_id),
                "action_id": remediation.action_id,
                "execution_status": remediation.execution_status,
            },
        )

        pre_health: HealthSnapshot | None = None
        if remediation.pre_action_evidence and "health_snapshot" in remediation.pre_action_evidence:
            try:
                pre_health = HealthSnapshot.model_validate(
                    remediation.pre_action_evidence["health_snapshot"]
                )
            except Exception:
                pre_health = None

        checks: list[VerificationCheckItem] = []
        remaining_errors: list[str] = []
        probe_crashed = False

        # Independent Check 1 & 2: Post-remediation health & database snapshot
        try:
            post_health = self.capture_health_snapshot(settings, now=verified_at)
        except Exception as exc:
            probe_crashed = True
            post_health = HealthSnapshot(
                captured_at=verified_at,
                application_status="unknown",
                health_http_status=500,
                database_connected=False,
                database_status="unknown",
                detail=f"Verification snapshot crashed ({type(exc).__name__})",
            )
            remaining_errors.append(post_health.detail or "Verification snapshot failed")

        app_ok = (
            not probe_crashed
            and post_health.health_http_status == 200
            and post_health.application_status == "healthy"
        )
        checks.append(
            VerificationCheckItem(
                check_name="application_health",
                passed=app_ok,
                detail=(
                    f"Application health HTTP {post_health.health_http_status} ({post_health.application_status})"
                    if app_ok
                    else (
                        post_health.detail
                        or f"Application unhealthy (HTTP {post_health.health_http_status})"
                    )
                ),
                observed={
                    "http_status": post_health.health_http_status,
                    "application_status": post_health.application_status,
                },
            )
        )
        if not app_ok and post_health.detail:
            remaining_errors.append(post_health.detail)
        elif not app_ok:
            remaining_errors.append(
                f"Application health check returned HTTP {post_health.health_http_status}"
            )

        db_ok = not probe_crashed and post_health.database_connected
        checks.append(
            VerificationCheckItem(
                check_name="database_connectivity",
                passed=db_ok,
                detail=(
                    f"PostgreSQL connectivity '{post_health.database_status}'"
                    if db_ok
                    else f"PostgreSQL disconnected ({post_health.database_status})"
                ),
                observed={
                    "database_connected": post_health.database_connected,
                    "database_status": post_health.database_status,
                },
            )
        )
        if not db_ok:
            remaining_errors.append("PostgreSQL connectivity check failed")

        # Independent Check 3: Read-only incident diagnostic probe
        diag_check = "database_ping"
        diag_ok = False
        try:
            diag_result = sanitize_structure(
                self._diagnostic_runner(diag_check), secrets=secrets
            )
            diag_ok = bool(diag_result.get("passed"))
            checks.append(
                VerificationCheckItem(
                    check_name="incident_diagnostic",
                    passed=diag_ok,
                    detail=f"Predefined diagnostic '{diag_check}' passed={diag_ok}",
                    observed=diag_result,
                )
            )
            if not diag_ok and diag_result.get("error"):
                remaining_errors.append(str(diag_result["error"]))
        except Exception as exc:
            probe_crashed = True
            err = f"Diagnostic probe '{diag_check}' failed ({type(exc).__name__})"
            remaining_errors.append(err)
            checks.append(
                VerificationCheckItem(
                    check_name="incident_diagnostic",
                    passed=False,
                    detail=err,
                    observed={},
                )
            )

        # Independent Check 4: Existing incident detection rule re-evaluation
        signal_active, signal_detail = self._incident_signal_active(
            settings, incident, post_health
        )
        checks.append(
            VerificationCheckItem(
                check_name="incident_detection_signal",
                passed=not signal_active,
                detail=signal_detail,
                observed={
                    "fingerprint": incident.fingerprint,
                    "signal_still_active": signal_active,
                    "error_logs_in_window": post_health.error_logs_in_window,
                    "http_5xx_in_window": post_health.http_5xx_in_window,
                },
            )
        )
        if signal_active:
            remaining_errors.append(signal_detail)

        # Determine truthful recovery status
        all_passed = app_ok and db_ok and diag_ok and not signal_active and not probe_crashed
        if remediation.execution_status == "pending_manual" and not all_passed:
            recovery_status: RecoveryStatus = "verification_pending"
        elif probe_crashed:
            recovery_status = "verification_failed"
        elif all_passed:
            recovery_status = "recovered"
        elif (
            pre_health is not None
            and (
                (not pre_health.database_connected and post_health.database_connected)
                or (
                    pre_health.application_status != "healthy"
                    and post_health.application_status == "healthy"
                )
            )
            and not all_passed
        ):
            recovery_status = "partially_recovered"
        else:
            recovery_status = "not_recovered"

        # Collect post-action verification evidence in PostgreSQL (and recovery evidence if resolved)
        post_ev_id = uuid4()
        post_ev_content = sanitize_structure(
            {
                "remediation_id": str(remediation_id),
                "action_id": remediation.action_id,
                "execution_status": remediation.execution_status,
                "recovery_status": recovery_status,
                "verified_at": verified_at.isoformat(),
                "checks": [c.model_dump(mode="json") for c in checks],
                "remaining_errors": remaining_errors,
                "post_health": post_health.model_dump(mode="json"),
            },
            secrets=secrets,
        )
        post_evidence_record = EvidenceRecord(
            id=post_ev_id,
            incident_id=incident.id,
            evidence_type="remediation_verification",
            source="recovery_verification_service",
            content=post_ev_content,
            collected_at=verified_at,
        )
        evidence_to_persist = [post_evidence_record]

        incident_resolved = False
        recovery_ev_id: UUID | None = None

        if recovery_status == "recovered":
            # Only resolve incident AFTER independent health, DB, and detection criteria pass
            db_obj = DatabaseStatus(connected=True, status=post_health.database_status)
            health_obj = HealthReport(
                status=post_health.application_status,
                application=settings.app_name,
                database=post_health.database_status,
            )
            recovery_ev = collect_recovery_evidence(
                settings,
                incident_id=incident.id,
                detection_rule=incident.fingerprint,
                resolved_at=verified_at,
                db_status=db_obj,
                health_report=health_obj,
            )
            recovery_ev_id = recovery_ev.id
            evidence_to_persist.append(recovery_ev)
            self._incident_repo.add_evidence(settings, evidence_to_persist)
            resolved_inc = self._incident_repo.resolve_incident_by_id(
                settings, incident_id=incident.id, resolved_at=verified_at
            )
            incident_resolved = resolved_inc is not None or incident.status == "resolved"
        else:
            self._incident_repo.add_evidence(settings, evidence_to_persist)

        verification_result = RecoveryVerificationResult(
            remediation_id=remediation_id,
            incident_id=incident.id,
            pre_remediation_health=pre_health,
            action_execution_result=remediation.execution_result,
            post_remediation_health=post_health,
            verification_timestamp=verified_at,
            verification_checks_performed=checks,
            recovery_status=recovery_status,
            remaining_errors=list(dict.fromkeys(remaining_errors)),
            incident_resolved=incident_resolved,
            post_action_evidence_id=post_ev_id,
            recovery_evidence_id=recovery_ev_id,
        )

        new_status: RemediationStatus = (
            "pending_manual"
            if recovery_status == "verification_pending"
            else recovery_status
        )
        updated_remediation = remediation.model_copy(
            update={
                "status": new_status,
                "post_action_evidence": post_ev_content,
                "verification_result": verification_result,
                "recovery_status": recovery_status,
                "updated_at": verified_at,
                "completed_at": (
                    remediation.completed_at or verified_at
                    if recovery_status != "verification_pending"
                    else None
                ),
            }
        )
        self._remediation_repo.update_remediation(settings, updated_remediation)

        self._audit.record_event(
            settings,
            event_type="recovery_verified" if recovery_status == "recovered" else "recovery_not_verified",
            actor="recovery_verification_service",
            action_summary=(
                f"Recovery verification for remediation {remediation_id}: "
                f"status={recovery_status}, incident_resolved={incident_resolved}"
            ),
            decision=recovery_status,
            incident_id=incident.id,
            relevant_references={
                "remediation_id": str(remediation_id),
                "action_id": remediation.action_id,
                "recovery_status": recovery_status,
                "incident_resolved": incident_resolved,
                "post_action_evidence_id": str(post_ev_id),
            },
        )
        return updated_remediation


_RECOVERY_VERIFICATION_SERVICE = RecoveryVerificationService()


def get_recovery_verification_service() -> RecoveryVerificationService:
    """Return the shared RecoveryVerificationService singleton."""
    return _RECOVERY_VERIFICATION_SERVICE
