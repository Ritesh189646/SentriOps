"""Tests for Phase 2 incident detection, deduplication, recovery, and evidence collection."""

import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

import psycopg

from app.config import Settings
from app.database import DatabaseStatus
from app.logging_config import InMemoryLogRingBuffer
from app.metrics import RequestMetricsTracker
from app.repositories.incident_repository import IncidentRepository
from app.services.evidence_service import collect_incident_evidence
from app.services.health_service import HealthReport
from app.services.monitoring_service import MonitoringOverlapError, MonitoringService


def _make_isolated_service(
    *,
    db_connected: list[bool],
    health_ok: list[bool] | None = None,
    log_buffer: InMemoryLogRingBuffer | None = None,
    metrics: RequestMetricsTracker | None = None,
) -> tuple[MonitoringService, IncidentRepository]:
    repo = IncidentRepository()
    buf = log_buffer if log_buffer is not None else InMemoryLogRingBuffer(maxlen=100)
    tracker = metrics if metrics is not None else RequestMetricsTracker(maxlen=100)
    health_flag = health_ok if health_ok is not None else [True]

    def _db_check(_settings: Settings) -> DatabaseStatus:
        if db_connected[0]:
            return DatabaseStatus(connected=True, status="connected")
        return DatabaseStatus(
            connected=False,
            status="disconnected",
            error="Database connection refused (OperationalError)",
        )

    def _health_eval(_settings: Settings) -> tuple[int, HealthReport]:
        if db_connected[0] and health_flag[0]:
            return (
                200,
                HealthReport(
                    status="healthy",
                    application="sentriops",
                    database="connected",
                ),
            )
        return (
            503,
            HealthReport(
                status="unhealthy",
                application="sentriops",
                database="connected" if db_connected[0] else "disconnected",
                detail="Database connection refused (OperationalError)"
                if not db_connected[0]
                else "Application degraded",
            ),
        )

    service = MonitoringService(
        repository=repo,
        log_buffer=buf,
        metrics=tracker,
        db_checker=_db_check,
        health_evaluator=_health_eval,
    )
    return service, repo


def test_healthy_application_creates_no_incidents(test_settings: Settings, monkeypatch) -> None:
    """When DB and app health are healthy and thresholds are not crossed, 0 incidents are created."""
    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("no live db in unit test")),
    )
    service, repo = _make_isolated_service(db_connected=[True])

    summary = service.run_cycle(test_settings)

    assert summary.status == "completed"
    assert summary.incidents_created == 0
    assert summary.incidents_updated == 0
    assert summary.incidents_resolved == 0
    assert summary.signals["database_connected"] is True
    assert summary.signals["application_health"] == "healthy"
    items, _ = repo.list_incidents(test_settings)
    assert items == []


def test_postgres_unavailable_detects_deduplicates_and_recovers(
    test_settings: Settings, monkeypatch, tmp_path: Path
) -> None:
    """Outage creates 1 incident + evidence, deduplicates repeats, and resolves on recovery."""
    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("connection refused")),
    )
    settings = test_settings.model_copy(
        update={"pending_incidents_file": str(tmp_path / "pending.json")}
    )
    db_state = [False]
    service, repo = _make_isolated_service(db_connected=db_state)

    # Cycle 1: Outage detected -> 1 incident created with evidence
    cycle1 = service.run_cycle(settings)
    assert cycle1.incidents_created == 1
    assert cycle1.evidence_collected >= 4

    incidents, mode = repo.list_incidents(settings)
    assert mode == "local_buffer"
    assert len(incidents) == 1
    incident = incidents[0]
    assert incident.fingerprint == "postgres:connectivity_unavailable"
    assert incident.status == "open"
    assert incident.severity == "critical"

    evidence = repo.list_evidence(settings, incident.id)
    assert evidence is not None
    assert len(evidence) >= 4
    evidence_types = {item.evidence_type for item in evidence}
    assert {"detection_summary", "health_snapshot", "application_logs", "http_5xx_metrics"} <= evidence_types

    # Cycle 2: Ongoing outage -> deduplicated (updated, not recreated)
    cycle2 = service.run_cycle(settings)
    assert cycle2.incidents_created == 0
    assert cycle2.incidents_updated == 1
    incidents_after_repeat, _ = repo.list_incidents(settings)
    assert len(incidents_after_repeat) == 1

    # Cycle 3: PostgreSQL recovers -> incident marked resolved with recovery evidence
    db_state[0] = True
    cycle3 = service.run_cycle(settings)
    assert cycle3.incidents_resolved == 1

    resolved = repo.get_incident(settings, incident.id)
    assert resolved is not None
    assert resolved.status == "resolved"
    assert resolved.resolved_at is not None

    evidence_after_recovery = repo.list_evidence(settings, incident.id)
    assert evidence_after_recovery is not None
    assert any(ev.evidence_type == "recovery_verification" for ev in evidence_after_recovery)


def test_repeated_error_logs_and_http_5xx_trigger_incidents(
    test_settings: Settings, monkeypatch
) -> None:
    """Crossing configured error-log and HTTP 5xx thresholds creates respective incidents."""
    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test buffer")),
    )
    buf = InMemoryLogRingBuffer(maxlen=50)
    buf.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    for idx in range(3):
        record = logging.LogRecord(
            name="sentri_ops.api",
            level=logging.ERROR,
            pathname=__file__,
            lineno=1,
            msg=f"Simulated error #{idx}",
            args=(),
            exc_info=None,
        )
        buf.emit(record)

    tracker = RequestMetricsTracker(maxlen=50)
    for _ in range(3):
        tracker.record_response("GET", "/broken", 500)

    service, repo = _make_isolated_service(
        db_connected=[True],
        log_buffer=buf,
        metrics=tracker,
    )

    summary = service.run_cycle(test_settings)
    assert summary.incidents_created == 2
    incidents, _ = repo.list_incidents(test_settings)
    fingerprints = {inc.fingerprint for inc in incidents}
    assert fingerprints == {"app:repeated_error_logs", "app:http_5xx_spike"}


def test_evidence_records_unavailable_log_source_honestly(test_settings: Settings, tmp_path: Path) -> None:
    """When configured log file is missing and buffer is empty, evidence reports unavailable."""
    missing_log = tmp_path / "does_not_exist.log"
    settings = test_settings.model_copy(update={"log_file": str(missing_log)})
    empty_buffer = InMemoryLogRingBuffer(maxlen=20)

    items = collect_incident_evidence(
        settings,
        incident_id=uuid4(),
        incident_type="postgres_unavailable",
        severity="critical",
        detection_rule="postgres_connectivity == disconnected",
        detected_at=datetime.now(timezone.utc),
        error_messages=["Database connection refused"],
        db_status=DatabaseStatus(connected=False, status="disconnected", error="refused"),
        health_report=HealthReport(
            status="unhealthy", application="sentriops", database="disconnected"
        ),
        log_buffer=empty_buffer,
        metrics=None,
    )

    by_type = {item.evidence_type: item for item in items}
    log_evidence = by_type["application_logs"].content
    assert log_evidence["available"] is False
    assert "does not exist" in log_evidence["reason"]
    assert "recent_logs" not in log_evidence

    metrics_evidence = by_type["http_5xx_metrics"].content
    assert metrics_evidence["available"] is False
    assert "unavailable" in metrics_evidence["reason"].lower()


def test_secret_redaction_in_stored_evidence(test_settings: Settings, tmp_path: Path) -> None:
    """Passwords, DSNs, and tokens must be redacted before evidence is returned/stored."""
    log_file = tmp_path / "app.log"
    log_file.write_text(
        "2026-12-02 10:30:00 ERROR api Connect failed postgresql://user:supersecret@postgres:5432/db\n"
        "2026-12-02 10:30:01 ERROR api Bad config password=test_only_secret_value Bearer abc123token\n",
        encoding="utf-8",
    )
    settings = test_settings.model_copy(update={"log_file": str(log_file)})

    items = collect_incident_evidence(
        settings,
        incident_id=uuid4(),
        incident_type="config_error",
        severity="high",
        detection_rule="test_rule",
        detected_at=datetime.now(timezone.utc),
        error_messages=[
            "Failed with password=test_only_secret_value and postgresql://admin:rawpass@db:5432/app"
        ],
        db_status=DatabaseStatus(connected=False, status="disconnected", error="auth failed"),
        health_report=HealthReport(
            status="unhealthy", application="sentriops", database="disconnected"
        ),
    )

    serialized = "\n".join(str(item.content) for item in items)
    assert "test_only_secret_value" not in serialized
    assert "supersecret" not in serialized
    assert "rawpass" not in serialized
    assert "abc123token" not in serialized
    assert "***" in serialized


def test_monitoring_cycle_prevents_overlap(test_settings: Settings, monkeypatch) -> None:
    """Concurrent run_cycle invocations must raise MonitoringOverlapError instead of overlapping."""
    entered = threading.Event()
    release = threading.Event()

    def _slow_db_check(_settings: Settings) -> DatabaseStatus:
        entered.set()
        release.wait(timeout=2)
        return DatabaseStatus(connected=True, status="connected")

    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test")),
    )
    service = MonitoringService(
        repository=IncidentRepository(),
        log_buffer=InMemoryLogRingBuffer(maxlen=10),
        metrics=RequestMetricsTracker(maxlen=10),
        db_checker=_slow_db_check,
        health_evaluator=lambda _s: (
            200,
            HealthReport(status="healthy", application="sentriops", database="connected"),
        ),
    )

    errors: list[Exception] = []
    worker = threading.Thread(target=lambda: service.run_cycle(test_settings))
    worker.start()
    assert entered.wait(timeout=2)

    try:
        try:
            service.run_cycle(test_settings)
        except MonitoringOverlapError as exc:
            errors.append(exc)
    finally:
        release.set()
        worker.join(timeout=2)

    assert len(errors) == 1
