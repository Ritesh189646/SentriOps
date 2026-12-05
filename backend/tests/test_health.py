"""Tests for root and health API endpoints."""

from fastapi.testclient import TestClient

from app.database import DatabaseStatus


def test_root_endpoint(client: TestClient) -> None:
    """GET / should return application metadata and health endpoint pointer."""
    response = client.get("/")

    assert response.status_code == 200
    payload = response.json()
    assert payload["application"] == "sentriops"
    assert payload["environment"] == "test"
    assert payload["status"] == "running"
    assert payload["health_endpoint"] == "/health"


def test_health_endpoint_healthy(client: TestClient, monkeypatch) -> None:
    """GET /health should return 200 and connected status when PostgreSQL responds."""
    monkeypatch.setattr(
        "app.services.health_service.check_database_connection",
        lambda _settings: DatabaseStatus(connected=True, status="connected"),
    )

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "healthy",
        "application": "sentriops",
        "database": "connected",
    }


def test_health_endpoint_unhealthy_when_db_down(client: TestClient, monkeypatch) -> None:
    """GET /health must return 503 and unhealthy status when PostgreSQL is unavailable."""
    monkeypatch.setattr(
        "app.services.health_service.check_database_connection",
        lambda _settings: DatabaseStatus(
            connected=False,
            status="disconnected",
            error="Database connection refused (OperationalError)",
        ),
    )

    response = client.get("/health")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "unhealthy"
    assert payload["application"] == "sentriops"
    assert payload["database"] == "disconnected"
    assert "OperationalError" in payload["detail"]
    assert "test_only_secret_value" not in response.text
