"""API tests for /incidents and /monitoring endpoints."""

from collections.abc import Iterator
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.database import DatabaseStatus
from app.logging_config import InMemoryLogRingBuffer
from app.main import app
from app.metrics import RequestMetricsTracker
from app.repositories.incident_repository import IncidentRepository, get_incident_repository
from app.services.health_service import HealthReport
from app.services.monitoring_service import MonitoringService, get_monitoring_service


@pytest.fixture
def phase2_client(
    test_settings: Settings, monkeypatch
) -> Iterator[tuple[TestClient, list[bool]]]:
    """Provide an isolated TestClient wired to a fresh repository & monitoring service."""
    monkeypatch.setattr(
        "app.repositories.incident_repository.get_connection",
        lambda _s: (_ for _ in ()).throw(psycopg.OperationalError("unit test isolated")),
    )
    db_connected = [True]
    repo = IncidentRepository()
    monitoring = MonitoringService(
        repository=repo,
        log_buffer=InMemoryLogRingBuffer(maxlen=50),
        metrics=RequestMetricsTracker(maxlen=50),
        db_checker=lambda _s: DatabaseStatus(
            connected=db_connected[0],
            status="connected" if db_connected[0] else "disconnected",
            error=None if db_connected[0] else "Database connection refused (OperationalError)",
        ),
        health_evaluator=lambda _s: (
            (
                200,
                HealthReport(
                    status="healthy", application="sentriops", database="connected"
                ),
            )
            if db_connected[0]
            else (
                503,
                HealthReport(
                    status="unhealthy",
                    application="sentriops",
                    database="disconnected",
                    detail="Database connection refused (OperationalError)",
                ),
            )
        ),
    )

    app.dependency_overrides[get_settings] = lambda: test_settings
    app.dependency_overrides[get_incident_repository] = lambda: repo
    app.dependency_overrides[get_monitoring_service] = lambda: monitoring

    with TestClient(app) as client:
        yield client, db_connected

    app.dependency_overrides.clear()


def test_monitoring_status_and_manual_run_endpoints(
    phase2_client: tuple[TestClient, list[bool]],
) -> None:
    """POST /monitoring/run and GET /monitoring/status should execute and report cycle state."""
    client, db_connected = phase2_client

    status_before = client.get("/monitoring/status")
    assert status_before.status_code == 200
    assert status_before.json()["total_cycles"] == 0
    assert status_before.json()["last_run_at"] is None

    # Trigger outage and run monitoring
    db_connected[0] = False
    run_resp = client.post("/monitoring/run")
    assert run_resp.status_code == 200
    run_data = run_resp.json()
    assert run_data["status"] == "completed"
    assert run_data["incidents_created"] == 1
    assert run_data["evidence_collected"] >= 4

    status_after = client.get("/monitoring/status")
    assert status_after.status_code == 200
    status_json = status_after.json()
    assert status_after.json()["total_cycles"] == 1
    assert status_json["last_run_at"] is not None
    assert status_json["last_run_status"] == "completed"
    assert status_json["buffered_incidents_count"] == 1


def test_incidents_list_detail_and_evidence_endpoints(
    phase2_client: tuple[TestClient, list[bool]],
) -> None:
    """GET /incidents, /incidents/{id}, and /incidents/{id}/evidence return stored records."""
    client, db_connected = phase2_client
    db_connected[0] = False
    client.post("/monitoring/run")

    list_resp = client.get("/incidents")
    assert list_resp.status_code == 200
    list_data = list_resp.json()
    assert list_data["count"] == 1
    incident_id = list_data["items"][0]["id"]

    detail_resp = client.get(f"/incidents/{incident_id}")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["id"] == incident_id
    assert detail_resp.json()["status"] == "open"

    evidence_resp = client.get(f"/incidents/{incident_id}/evidence")
    assert evidence_resp.status_code == 200
    ev_data = evidence_resp.json()
    assert ev_data["incident_id"] == incident_id
    assert ev_data["count"] >= 4


def test_incident_not_found_and_validation_errors(
    phase2_client: tuple[TestClient, list[bool]],
) -> None:
    """Non-existent UUIDs return 404 and invalid UUIDs/filters return 422."""
    client, _ = phase2_client
    missing_id = uuid4()

    assert client.get(f"/incidents/{missing_id}").status_code == 404
    assert client.get(f"/incidents/{missing_id}/evidence").status_code == 404
    assert client.get("/incidents/not-a-uuid").status_code == 422
    assert client.get("/incidents?status=invalid").status_code == 422
